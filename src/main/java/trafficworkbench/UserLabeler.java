package trafficworkbench;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.message.HttpMessage;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

final class UserLabeler {
    private static final int MAX_SESSIONS = 2_000;
    private final Map<SessionKey, Session> sessions = new LinkedHashMap<>(16, 0.75f, true);
    private long nextSessionNumber = 1;

    record Outcome(String label, SessionActivity.EventType event, String eventUser, String detail) {}

    String label(CaptureProfile.Compiled profile, HttpRequest request, HttpResponse response, int limit) {
        return label(profile, request, response, limit, System.currentTimeMillis());
    }

    String label(CaptureProfile.Compiled profile, HttpRequest request, HttpResponse response, int limit, long time) {
        return label(profile, request, response, limit, time, true);
    }

    String label(CaptureProfile.Compiled profile, HttpRequest request, HttpResponse response,
                 int limit, long time, boolean allowNewSession) {
        return label(profile, request, response, limit, time, time, allowNewSession);
    }

    String label(CaptureProfile.Compiled profile, HttpRequest request, HttpResponse response,
                 int limit, long time, long responseTime, boolean allowNewSession) {
        return evaluate(profile, request, response, limit, time, responseTime, allowNewSession, null).label();
    }

    Outcome evaluate(CaptureProfile.Compiled profile, HttpRequest request, HttpResponse response,
                     int limit, long time, long responseTime, boolean allowNewSession, SessionActivity activity) {
        if (profile.settings().expression().isEmpty()) {
            return new Outcome("", null, "", "");
        }
        Supplier<String> fromRequest = () -> profile.identify(request, request.query(), limit);
        Supplier<String> fromResponse = () -> profile.identify(response, null, limit);
        boolean logoutRequest = profile.logout().matchesRequest(request, limit);
        boolean logoutConfirmed = logoutRequest && profile.logout().confirms(response, limit);
        boolean start = !logoutRequest && profile.canIdentify(request, limit);
        boolean newLogin = start && profile.hasExplicitStart();
        boolean confirmedLogin = profile.settings().sessionCookie().isEmpty()
                || response != null && response.statusCode() >= 200 && response.statusCode() < 400;
        String direct = !start || !allowNewSession || !confirmedLogin ? "" : switch (profile.settings().source()) {
            case REQUEST -> fromRequest.get();
            case RESPONSE -> fromResponse.get();
            case REQUEST_FIRST -> first(fromRequest, fromResponse);
            case RESPONSE_FIRST -> first(fromResponse, fromRequest);
        };
        String loginRejection = "";
        if (newLogin && allowNewSession && direct.isEmpty()) {
            if (!confirmedLogin) {
                loginRejection = response == null
                        ? "No response received"
                        : "HTTP " + response.statusCode() + " (requires 2xx or 3xx)";
            } else if (bodyExceedsLimit(profile.settings().source(), request, response, limit)) {
                loginRejection = "User identifier not found (body exceeded " + (limit / 1024) + " KiB limit)";
            } else {
                loginRejection = "User identifier not found or ambiguous";
            }
        }

        Outcome outcome;
        if (profile.settings().sessionCookie().isEmpty()) {
            if (!direct.isEmpty()) {
                outcome = new Outcome(direct, SessionActivity.EventType.LOGIN_MATCHED, direct,
                        "Direct user label (no session cookie)");
            } else if (!loginRejection.isEmpty()) {
                outcome = new Outcome("", SessionActivity.EventType.LOGIN_REJECTED, "", loginRejection);
            } else {
                outcome = new Outcome("", null, "", "");
            }
        } else {
            String logoutRejection = logoutRequest && !logoutConfirmed
                    ? profile.logout().rejectionReason(response, limit) : "";
            outcome = correlate(profile, request, response, direct, time, responseTime, newLogin,
                    logoutConfirmed, logoutRejection, loginRejection);
        }

        if (activity != null && outcome.event() != null) {
            recordOutcome(activity, profile.settings(), request, response, responseTime, outcome);
        }
        return outcome;
    }

    private static void recordOutcome(SessionActivity activity, CaptureProfile settings, HttpRequest request,
                                      HttpResponse response, long eventTime, Outcome outcome) {
        long timestamp = eventTime <= 0 ? System.currentTimeMillis() : eventTime;
        String host = request.httpService() == null ? "" : request.httpService().host();
        String method = request.method();
        String path = request.pathWithoutQuery();
        int status = response == null ? 0 : response.statusCode();
        activity.recordEvent(timestamp, outcome.event(), outcome.eventUser(), host, method, path, status,
                settings.sessionCookie(), outcome.detail());
        if (!outcome.label().isEmpty() && outcome.event() != SessionActivity.EventType.SESSION_LABELED) {
            activity.recordLabeled(timestamp);
        }
    }

    synchronized boolean hasSession() {
        return !sessions.isEmpty();
    }

    synchronized List<SessionActivity.ActiveSession> activeSessions(String cookieName, long now, long idleTimeoutMs) {
        if (sessions.isEmpty()) return List.of();
        var active = new ArrayList<SessionActivity.ActiveSession>();
        for (var entry : sessions.entrySet()) {
            SessionKey key = entry.getKey();
            Session session = entry.getValue();
            if (expired(session, now, idleTimeoutMs)) continue;
            active.add(new SessionActivity.ActiveSession(
                    session.id, session.user, key.host, key.port, key.secure,
                    cookieName, session.startedAt, session.lastSeen, session.expiresAt, session.labeledCount));
        }
        active.sort(Comparator.comparingLong(SessionActivity.ActiveSession::lastSeenAt).reversed());
        return active;
    }

    private synchronized Outcome correlate(CaptureProfile.Compiled profile, HttpRequest request,
                                           HttpResponse response, String direct, long now, long responseTime,
                                           boolean newLogin, boolean loggedOut, String logoutRejection,
                                           String loginRejection) {
        String name = profile.settings().sessionCookie();
        var incoming = Cookies.fields(request, false, name).stream()
                .map(Cookies.Field::value).filter(value -> !value.isEmpty()).distinct().toList();
        var updates = Cookies.fields(response, true, name).stream().distinct().toList();
        if (incoming.size() > 1 || updates.size() > 1) {
            boolean removed = false;
            if (newLogin || loggedOut || !updates.isEmpty()) {
                for (String value : incoming) {
                    if (sessions.remove(sessionKey(request, value)) != null) removed = true;
                }
                for (var update : updates) {
                    if (sessions.remove(sessionKey(request, update.value())) != null) removed = true;
                }
            }
            if (loggedOut) {
                return new Outcome(direct, SessionActivity.EventType.LOGOUT_CONFIRMED, direct,
                        removed ? "Session ended (multiple cookie values cleared)" : "Logout matched (no active session)");
            }
            if (!logoutRejection.isEmpty()) {
                return new Outcome(direct, SessionActivity.EventType.LOGOUT_REJECTED, direct, logoutRejection);
            }
            if (!direct.isEmpty() || !loginRejection.isEmpty()) {
                return new Outcome(direct, SessionActivity.EventType.LOGIN_REJECTED, direct,
                        "Multiple values for cookie " + name);
            }
            if (removed) {
                return new Outcome(direct, SessionActivity.EventType.SESSION_CONFLICT, "",
                        "Multiple values for cookie " + name);
            }
            return new Outcome(direct, null, "", "");
        }
        SessionKey key = sessionKey(request, incoming.isEmpty() ? "" : incoming.get(0));
        Session existing = key == null ? null : sessions.get(key);
        var update = updates.isEmpty() ? null : updates.get(0);
        SessionKey newKey = update == null ? null : sessionKey(request, update.value());
        Session destination = newKey == null || newKey.equals(key) ? null : sessions.get(newKey);
        if (existing != null && now < existing.availableAt || destination != null && now < destination.availableAt) {
            // Overlapping transitions can disagree about who owns a cookie. Wait for a later login to re-establish it.
            boolean removed = false;
            String affectedUser = existing != null ? existing.user : destination.user;
            if (newLogin || loggedOut || update != null) {
                if (sessions.remove(key) != null) removed = true;
                if (sessions.remove(newKey) != null) removed = true;
            }
            if (loggedOut) {
                return new Outcome(direct, SessionActivity.EventType.LOGOUT_CONFIRMED,
                        direct.isEmpty() ? affectedUser : direct,
                        removed ? "Session ended" : "Logout matched (no active session)");
            }
            if (!logoutRejection.isEmpty()) {
                return new Outcome(direct, SessionActivity.EventType.LOGOUT_REJECTED,
                        direct.isEmpty() ? affectedUser : direct, logoutRejection);
            }
            if (!direct.isEmpty() || !loginRejection.isEmpty()) {
                return new Outcome(direct, SessionActivity.EventType.LOGIN_REJECTED, direct,
                        "Overlapping session transition");
            }
            if (removed) {
                return new Outcome(direct, SessionActivity.EventType.SESSION_CONFLICT, affectedUser,
                        "Overlapping session transition");
            }
            return new Outcome(direct, null, "", "");
        }
        long ttl = profile.settings().sessionMinutes() * 60_000L;
        Session expiredSession = null;
        String expiredReason = "";
        if (existing != null && expired(existing, now, ttl)) {
            expiredSession = existing;
            expiredReason = now >= existing.expiresAt ? "Cookie expired" : "Idle timeout exceeded";
            sessions.remove(key);
            existing = null;
        }
        String previous = existing == null || newLogin ? "" : existing.user;
        String label = direct.isEmpty() ? previous : direct;
        boolean conflictingRotation = !newLogin && !label.isEmpty() && destination != null
                && !expired(destination, now, ttl) && !destination.user.equals(label);
        if (loggedOut || conflictingRotation || update != null && update.expiredAt(responseTime) || newLogin && direct.isEmpty()) {
            Session removedPrimary = sessions.remove(key);
            Session removedNew = sessions.remove(newKey);
            boolean hadActive = removedPrimary != null || removedNew != null;
            if (loggedOut) {
                String user = !label.isEmpty() ? label : expiredSession != null ? expiredSession.user : "";
                return new Outcome(label, SessionActivity.EventType.LOGOUT_CONFIRMED, user,
                        hadActive ? "Session ended" : "Logout matched (no active session for cookie)");
            }
            if (!logoutRejection.isEmpty()) {
                return new Outcome(label, SessionActivity.EventType.LOGOUT_REJECTED, label, logoutRejection);
            }
            if (conflictingRotation) {
                return new Outcome(label, SessionActivity.EventType.SESSION_CONFLICT, label,
                        "Conflicting cookie rotation across users");
            }
            if (newLogin && direct.isEmpty()) {
                return loginRejection.isEmpty()
                        ? new Outcome(label, null, "", "")
                        : new Outcome(label, SessionActivity.EventType.LOGIN_REJECTED, "", loginRejection);
            }
            if (update != null && update.expiredAt(responseTime)) {
                if (!direct.isEmpty()) {
                    return new Outcome(label, SessionActivity.EventType.LOGIN_REJECTED, direct,
                            "Cookie expired or cleared by response");
                }
                if (hadActive) {
                    String user = !label.isEmpty() ? label : removedPrimary != null ? removedPrimary.user : removedNew.user;
                    return new Outcome(label, SessionActivity.EventType.SESSION_EXPIRED, user,
                            "Cookie expired or cleared by response");
                }
            }
            if (expiredSession != null) {
                return new Outcome(label, SessionActivity.EventType.SESSION_EXPIRED, expiredSession.user, expiredReason);
            }
            return new Outcome(label, null, "", "");
        } else if (update != null && label.isEmpty()) {
            // A response without a known session can reissue a previously observed cookie.
            sessions.remove(newKey);
            if (!logoutRejection.isEmpty()) {
                return new Outcome("", SessionActivity.EventType.LOGOUT_REJECTED, "", logoutRejection);
            }
            if (expiredSession != null) {
                return new Outcome("", SessionActivity.EventType.SESSION_EXPIRED, expiredSession.user, expiredReason);
            }
            return new Outcome("", null, "", "");
        } else if (!label.isEmpty()) {
            boolean rotated = key != null && newKey != null && !newKey.equals(key);
            if (rotated) {
                sessions.remove(key);
            }
            SessionKey current = newKey == null ? key : newKey;
            if (current != null) {
                long expiry = update != null ? update.expiryAt(responseTime) : existing == null ? Long.MAX_VALUE : existing.expiresAt;
                long available = !direct.isEmpty() || update != null ? responseTime : existing.availableAt;
                long lastSeen = existing == null ? Math.max(now, available) : Math.max(existing.lastSeen, Math.max(now, available));
                boolean reusingExisting = existing != null && !newLogin && existing.user.equals(label);
                long id = reusingExisting ? existing.id : nextSessionNumber++;
                long startedAt = reusingExisting ? existing.startedAt : Math.max(now, available);
                long count = reusingExisting ? existing.labeledCount + 1 : 1;
                sessions.put(current, new Session(id, label, startedAt, lastSeen, expiry, available, count));
                if (sessions.size() > MAX_SESSIONS) {
                    sessions.remove(sessions.keySet().iterator().next());
                }
                if (!logoutRejection.isEmpty()) {
                    return new Outcome(label, SessionActivity.EventType.LOGOUT_REJECTED, label, logoutRejection);
                }
                if (!direct.isEmpty() && !reusingExisting) {
                    String detail = newKey != null
                            ? "Session #" + id + " started from response Set-Cookie"
                            : "Session #" + id + " started from request Cookie";
                    return new Outcome(label, SessionActivity.EventType.LOGIN_MATCHED, label, detail);
                }
                if (rotated) {
                    return new Outcome(label, SessionActivity.EventType.SESSION_ROTATED, label,
                            "Session #" + id + " cookie rotated");
                }
                return new Outcome(label, SessionActivity.EventType.SESSION_LABELED, label,
                        "Inherited from session #" + id);
            }
            if (!direct.isEmpty()) {
                return new Outcome(label, SessionActivity.EventType.LOGIN_REJECTED, direct,
                        "Session cookie " + name + " not present in request or response");
            }
        }
        if (!logoutRejection.isEmpty()) {
            return new Outcome(label, SessionActivity.EventType.LOGOUT_REJECTED,
                    expiredSession == null ? "" : expiredSession.user, logoutRejection);
        }
        if (expiredSession != null) {
            return new Outcome(label, SessionActivity.EventType.SESSION_EXPIRED, expiredSession.user, expiredReason);
        }
        return new Outcome(label, null, "", "");
    }

    private static boolean bodyExceedsLimit(CaptureProfile.Source source, HttpRequest request,
                                            HttpResponse response, int limit) {
        boolean requestOver = exceeds(request, limit);
        boolean responseOver = exceeds(response, limit);
        return switch (source) {
            case REQUEST -> requestOver;
            case RESPONSE -> responseOver;
            case REQUEST_FIRST, RESPONSE_FIRST -> requestOver || responseOver;
        };
    }

    private static boolean exceeds(HttpMessage message, int limit) {
        return message != null && message.body() != null && message.body().length() > limit;
    }

    private static boolean expired(Session session, long now, long idleTimeout) {
        return now >= session.expiresAt || idleTimeout > 0 && now - session.lastSeen > idleTimeout;
    }

    private static String first(Supplier<String> primary, Supplier<String> fallback) {
        String result = primary.get();
        return result.isEmpty() ? fallback.get() : result;
    }

    private static SessionKey sessionKey(HttpRequest request, String cookie) {
        var service = request.httpService();
        return cookie.isEmpty() ? null : new SessionKey(service.host().toLowerCase(java.util.Locale.ROOT), service.port(), service.secure(), cookie);
    }

    static boolean shouldAddNote(Annotations annotations, CaptureProfile profile, String label) {
        if (label == null || label.isEmpty()) return false;
        String current = annotations == null ? null : annotations.notes();
        return readNote(current, profile).isEmpty();
    }

    static Annotations addNote(Annotations annotations, CaptureProfile profile, String label) {
        if (label == null || label.isEmpty()) return annotations;
        if (annotations == null) {
            return Annotations.annotations(noteText(null, profile.notePrefix(), label));
        }
        String current = annotations.notes();
        if (!readNote(current, profile).isEmpty()) return annotations;
        String updated = noteText(current, profile.notePrefix(), label);
        return updated.equals(current) ? annotations : annotations.withNotes(updated);
    }

    static String noteText(String notes, String prefix, String label) {
        String line = prefix + ": " + label;
        if (notes == null || notes.isBlank()) {
            return line;
        }
        if (notes.lines().anyMatch(existing -> existing.strip().equals(line))) {
            return notes;
        }
        if (notes.endsWith("\n") || notes.endsWith("\r")) {
            return notes + line;
        }
        return notes + (notes.contains("\r\n") ? "\r\n" : "\n") + line;
    }

    static String readNote(String notes, CaptureProfile profile) {
        if (notes == null || notes.isBlank()) return "";
        String prefix = profile.notePrefix();
        String selectedField = switch (profile.locator()) {
            case FIELD, HEADER -> profile.expression();
            case REGEX -> "";
        };
        String configuredLabel = "";
        String selectedFieldLabel = "";
        String alternateLabel = "";
        var lines = notes.lines().iterator();
        while (lines.hasNext()) {
            String line = lines.next().stripLeading();
            String value = noteValue(line, prefix);
            if (!value.isEmpty()) configuredLabel = value;
            value = profile.locator() == CaptureProfile.Locator.FIELD && !line.startsWith(selectedField)
                    ? "" : noteValue(line, selectedField);
            if (!value.isEmpty()) selectedFieldLabel = value;
            if (prefix.equalsIgnoreCase("User")) {
                value = noteValue(line, "User Code");
                if (value.isEmpty()) value = noteValue(line, "UserCode");
                if (!value.isEmpty()) alternateLabel = value;
            }
        }
        if (!configuredLabel.isEmpty()) return configuredLabel;
        return selectedFieldLabel.isEmpty() ? alternateLabel : selectedFieldLabel;
    }

    private static String noteValue(String line, String name) {
        if (name.isEmpty() || !line.regionMatches(true, 0, name, 0, name.length())) return "";
        String rest = line.substring(name.length()).stripLeading();
        return rest.startsWith(":") ? rest.substring(1).strip() : "";
    }

    private record SessionKey(String host, int port, boolean secure, String cookie) {}
    private record Session(long id, String user, long startedAt, long lastSeen, long expiresAt, long availableAt, long labeledCount) {}
}
