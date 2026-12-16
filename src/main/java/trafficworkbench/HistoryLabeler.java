package trafficworkbench;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.function.BooleanSupplier;
import java.util.function.IntConsumer;

final class HistoryLabeler {
    private static final int MAX_CHANGES = 25_000;
    private static final int MAX_EVENTS = 250;

    record Change(Annotations annotations, String label) {}
    record Example(String event, String url, String label) {}
    record RuleEvent(long time, SessionActivity.EventType type, String user, String method, String path,
                     int status, String detail) {}
    record RuleSummary(int loginsMatched, int loginsRejected, int logoutsConfirmed, int logoutsRejected,
                       int sessionsRotated, int sessionsExpired, int sessionsConflicted) {}
    record Plan(CaptureProfile profile, List<Change> changes, List<Example> sample, List<RuleEvent> events,
                RuleSummary summary, int scanned, int existing, int conflicts, int undated, int distinctUsers,
                boolean limited) {}
    record ApplyResult(int added, int existing, int conflicts, int failed) {}

    private HistoryLabeler() {}

    static Plan plan(List<ProxyHttpRequestResponse> history, CaptureProfile.Compiled profile,
                     BooleanSupplier cancelled, IntConsumer progress) {
        return plan(history, profile, null, cancelled, progress);
    }

    static UserLabeler seed(List<ProxyHttpRequestResponse> history, CaptureProfile.Compiled profile,
                            BooleanSupplier cancelled) {
        var labeler = new UserLabeler();
        if (history == null || history.isEmpty() || !profile.settings().tracksSessions()) {
            return labeler;
        }
        var collected = collectTimed(history, profile, null, cancelled);
        for (TimedEntry entry : collected.entries()) {
            if (cancelled.getAsBoolean()) break;
            var response = ProxyMessages.response(entry.record());
            labeler.evaluate(profile, entry.request(), response,
                    Util.MAX_BODY_BYTES, entry.time().toEpochMilli(), entry.responseTime(), true, null);
        }
        return labeler;
    }

    static Plan plan(List<ProxyHttpRequestResponse> history, CaptureProfile.Compiled profile,
                     ProxyHttpRequestResponse anchor, BooleanSupplier cancelled, IntConsumer progress) {
        var collected = collectTimed(history, profile, anchor, cancelled);
        var filtered = collected.entries();
        int undated = collected.undated();
        var labeler = new UserLabeler();
        var changes = new ArrayList<Change>();
        var users = new java.util.HashSet<String>();
        var sample = new ArrayList<Example>(50);
        var events = new ArrayList<RuleEvent>();
        int scanned = 0;
        int existing = 0;
        int conflicts = 0;
        int loginsMatched = 0;
        int loginsRejected = 0;
        int logoutsConfirmed = 0;
        int logoutsRejected = 0;
        int sessionsRotated = 0;
        int sessionsExpired = 0;
        int sessionsConflicted = 0;
        boolean limited = false;
        boolean reachedAnchor = anchor == null;
        for (TimedEntry entry : filtered) {
            if (cancelled.getAsBoolean()) break;
            var record = entry.record();
            if (record == anchor) reachedAnchor = true;
            if (!reachedAnchor) continue;
            // Yield between batches so a large history does not occupy a core continuously.
            if ((scanned++ & 31) == 0) {
                progress.accept((int) (100L * scanned / filtered.size()));
                java.util.concurrent.locks.LockSupport.parkNanos(1_000_000);
            }
            var response = ProxyMessages.response(record);
            var outcome = labeler.evaluate(profile, entry.request(), response,
                    Util.MAX_BODY_BYTES, entry.time().toEpochMilli(), entry.responseTime(),
                    anchor == null || record == anchor, null);
            if (outcome.event() != null && outcome.event() != SessionActivity.EventType.SESSION_LABELED) {
                switch (outcome.event()) {
                    case LOGIN_MATCHED -> loginsMatched++;
                    case LOGIN_REJECTED -> loginsRejected++;
                    case LOGOUT_CONFIRMED -> logoutsConfirmed++;
                    case LOGOUT_REJECTED -> logoutsRejected++;
                    case SESSION_ROTATED -> sessionsRotated++;
                    case SESSION_EXPIRED -> sessionsExpired++;
                    case SESSION_CONFLICT -> sessionsConflicted++;
                    case SESSION_LABELED -> {}
                }
                if (events.size() < MAX_EVENTS) {
                    events.add(new RuleEvent(entry.time().toEpochMilli(), outcome.event(), outcome.eventUser(),
                            entry.request().method(), entry.request().pathWithoutQuery(),
                            response == null ? 0 : response.statusCode(), outcome.detail()));
                }
            }
            if (record == anchor && !labeler.hasSession()) {
                throw new IllegalArgumentException(profile.settings().ignoreSessionCookie()
                        ? "The selected login could not establish a session. Check the response status and identifier."
                        : "The selected login could not establish a session. Check the response status, identifier and cookie.");
            }
            String label = outcome.label();
            if (label.isEmpty() || !profile.includesPath(entry.request())) continue;
            var annotations = record.annotations();
            if (annotations == null) continue;
            users.add(label);
            String current = UserLabeler.readNote(annotations.notes(), profile.settings());
            if (!current.isEmpty()) {
                existing++;
                if (!current.equals(label)) conflicts++;
            } else if (changes.size() < MAX_CHANGES) {
                changes.add(new Change(annotations, label));
                if (sample.size() < 50) {
                    sample.add(new Example(sampleEventLabel(outcome.event()), entry.request().url(), label));
                }
            } else {
                limited = true;
            }
        }
        if (!cancelled.getAsBoolean()) progress.accept(100);
        var summary = new RuleSummary(loginsMatched, loginsRejected, logoutsConfirmed, logoutsRejected,
                sessionsRotated, sessionsExpired, sessionsConflicted);
        return new Plan(profile.settings(), List.copyOf(changes), List.copyOf(sample), List.copyOf(events), summary,
                scanned, existing, conflicts, undated, users.size(), limited);
    }

    static ApplyResult apply(Plan plan, BooleanSupplier cancelled, IntConsumer progress) {
        int applied = 0;
        int existing = 0;
        int conflicts = 0;
        int failed = 0;
        int i = 0;
        for (Change change : plan.changes()) {
            if (cancelled.getAsBoolean()) break;
            if ((i++ & 31) == 0) {
                progress.accept((int) (100L * i / plan.changes().size()));
                java.util.concurrent.locks.LockSupport.parkNanos(1_000_000);
            }
            try {
                Annotations annotations = change.annotations();
                String notes = annotations.notes();
                String current = UserLabeler.readNote(notes, plan.profile());
                if (current.isEmpty()) {
                    String updated = UserLabeler.noteText(notes, plan.profile().notePrefix(), change.label());
                    if (!updated.equals(notes)) {
                        annotations.setNotes(updated);
                    }
                    applied++;
                } else {
                    existing++;
                    if (!current.equals(change.label())) conflicts++;
                }
            } catch (RuntimeException ex) {
                failed++;
            }
        }
        if (!cancelled.getAsBoolean()) progress.accept(100);
        return new ApplyResult(applied, existing, conflicts, failed);
    }

    private static String sampleEventLabel(SessionActivity.EventType event) {
        if (event == null) return "Session";
        return switch (event) {
            case LOGIN_MATCHED -> "Login";
            case LOGOUT_CONFIRMED -> "Logout";
            case LOGOUT_REJECTED -> "Logout (unconfirmed)";
            case SESSION_ROTATED -> "Rotated";
            case SESSION_LABELED -> "Session";
            default -> event.label();
        };
    }

    private static Collected collectTimed(List<ProxyHttpRequestResponse> history, CaptureProfile.Compiled profile,
                                          ProxyHttpRequestResponse anchor, BooleanSupplier cancelled) {
        var filtered = new ArrayList<TimedEntry>();
        int undated = 0;
        for (var record : history) {
            if (cancelled.getAsBoolean()) break;
            HttpRequest request = ProxyMessages.request(record);
            if (request != null && profile.covers(request)) {
                var timing = record.timingData();
                var sent = timing == null ? null : timing.timeRequestSent();
                if (sent == null) sent = record.time();
                var time = sent == null ? null : sent.toInstant();
                if (time == null) {
                    if (record == anchor) throw new IllegalArgumentException("The selected login has no timestamp.");
                    undated++;
                } else {
                    var duration = timing == null ? null : timing.timeBetweenRequestSentAndEndOfResponse();
                    if (timing != null && duration == null) duration = timing.timeBetweenRequestSentAndStartOfResponse();
                    var completed = duration == null || duration.isNegative() ? time : time.plus(duration);
                    long responseTime = completed.toEpochMilli();
                    // Round up so an earlier request in the same millisecond cannot inherit a future response.
                    if (completed.getNano() % 1_000_000 != 0) responseTime++;
                    filtered.add(new TimedEntry(record, request, time, responseTime));
                }
            }
        }
        filtered.sort(Comparator.comparing(TimedEntry::time));
        return new Collected(filtered, undated);
    }

    private record Collected(List<TimedEntry> entries, int undated) {}
    private record TimedEntry(ProxyHttpRequestResponse record, HttpRequest request, Instant time, long responseTime) {}
}
