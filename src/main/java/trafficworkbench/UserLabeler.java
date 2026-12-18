package trafficworkbench;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.message.HttpMessage;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

final class UserLabeler {
    private static final int MAX_SESSIONS = 2_000;
    private static final SessionKey ANY_COOKIE_KEY = new SessionKey("*", 0, false, "*");
    private final Map<SessionKey, Session> sessions = new LinkedHashMap<>(16, 0.75f, true);
    private final ConcurrentHashMap<SessionKey, Session> visibleSessions = new ConcurrentHashMap<>();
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
        boolean tracksSessions = profile.settings().tracksSessions();
        boolean confirmedLogin = !tracksSessions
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
        if (!tracksSessions) {
            if (!direct.isEmpty()) {
                outcome = new Outcome(direct, SessionActivity.EventType.LOGIN_MATCHED, direct,
                        "Direct user label (no session cookie)");
            } else if (!loginRejection.isEmpty()) {
                outcome = new Outcome("", SessionActivity.EventType.LOGIN_REJECTED, "", loginRejection);
            } else {
                outcome = new Outcome("", null, "", "");
            }
        } else if (profile.settings().ignoreSessionCookie()) {
            String logoutRejection = logoutRequest && !logoutConfirmed
                    ? profile.logout().rejectionReason(response, limit) : "";
            outcome = correlateWithoutCookie(profile, request, direct, time, responseTime, newLogin,
                    logoutConfirmed, logoutRejection, loginRejection);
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

    /** Lock-free, header-only session lookup safe to call directly on Burp proxy threads. */
    String fastLabelForRequest(CaptureProfile.Compiled profile, HttpRequest request, long now) {
        var settings = profile.settings();
        if (settings.expression().isEmpty() || !settings.tracksSessions()) {
            return "";
        }
        if (profile.hasExplicitStart()) {
            if (profile.matchesStartHeader(request)) {
                return "";
            }
        } else if (settings.source() == CaptureProfile.Source.REQUEST
                || settings.source() == CaptureProfile.Source.REQUEST_FIRST) {
            return "";
        }
        long ttl = settings.sessionMinutes() * 60_000L;
        if (settings.ignoreSessionCookie()) {
            Session existing = visibleSessions.get(ANY_COOKIE_KEY);
            return existing != null && now >= existing.availableAt && !expired(existing, now, ttl)
                    ? existing.user : "";
        }
        String name = settings.sessionCookie();
        var incoming = Cookies.fields(request, false, name).stream()
                .map(Cookies.Field::value).filter(value -> !value.isEmpty()).distinct().toList();
        if (incoming.isEmpty()) {
            return "";
        }
        SessionKey key = resolveVisibleKey(request, incoming, now, ttl);
        if (key == null) {
            return "";
        }
        Session existing = visibleSessions.get(key);
        return existing != null && now >= existing.availableAt && !expired(existing, now, ttl)
                ? existing.user : "";
    }

    synchronized void mergeSeeded(UserLabeler seeded) {
        if (seeded == null) return;
        synchronized (seeded) {
            for (var entry : seeded.sessions.entrySet()) {
                if (!sessions.containsKey(entry.getKey())) {
                    Session source = entry.getValue();
                    long id = nextSessionNumber++;
                    putSession(entry.getKey(), new Session(id, source.user, source.startedAt, source.lastSeen,
                            source.expiresAt, source.availableAt, source.labeledCount,
                            source.host, source.port, source.secure));
                }
            }
        }
    }

    private void putSession(SessionKey key, Session session) {
        sessions.put(key, session);
        visibleSessions.put(key, session);
        if (sessions.size() > MAX_SESSIONS) {
            SessionKey oldest = sessions.keySet().iterator().next();
            sessions.remove(oldest);
            visibleSessions.remove(oldest);
        }
    }

    private Session removeSession(SessionKey key) {
        if (key == null) return null;
        visibleSessions.remove(key);
        return sessions.remove(key);
    }

    private static void recordOutcome(SessionActivity activity, CaptureProfile settings, HttpRequest request,
                                      HttpResponse response, long eventTime, Outcome outcome) {
        long timestamp = eventTime <= 0 ? System.currentTimeMillis() : eventTime;
        String host = request.httpService() == null ? "" : request.httpService().host();
        String method = request.method();
        String path = request.pathWithoutQuery();
        int status = response == null ? 0 : response.statusCode();
        String cookieName = settings.ignoreSessionCookie() ? "(ignored)" : settings.sessionCookie();
        activity.recordEvent(timestamp, outcome.event(), outcome.eventUser(), host, method, path, status,
                cookieName, outcome.detail());
        if (!outcome.label().isEmpty() && outcome.event() != SessionActivity.EventType.SESSION_LABELED) {
            activity.recordLabeled(timestamp);
        }
    }

    boolean hasSession() {
        return !visibleSessions.isEmpty();
    }

    List<SessionActivity.ActiveSession> activeSessions(String cookieName, long now, long idleTimeoutMs) {
        if (visibleSessions.isEmpty()) return List.of();
        var active = new ArrayList<SessionActivity.ActiveSession>();
        for (Session session : visibleSessions.values()) {
            if (expired(session, now, idleTimeoutMs)) continue;
            active.add(new SessionActivity.ActiveSession(
                    session.id, session.user, session.host, session.port, session.secure,
                    cookieName, session.startedAt, session.lastSeen, session.expiresAt, session.labeledCount));
        }
        active.sort(Comparator.comparingLong(SessionActivity.ActiveSession::lastSeenAt).reversed());
        return active;
    }

    private synchronized Outcome correlateWithoutCookie(CaptureProfile.Compiled profile, HttpRequest request,
                                                        String direct, long now, long responseTime,
                                                        boolean newLogin, boolean loggedOut, String logoutRejection,
                                                        String loginRejection) {
        Session existing = sessions.get(ANY_COOKIE_KEY);
        if (existing != null && now < existing.availableAt) {
            if (loggedOut) {
                boolean removed = removeSession(ANY_COOKIE_KEY) != null;
                return new Outcome(direct, SessionActivity.EventType.LOGOUT_CONFIRMED,
                        direct.isEmpty() ? existing.user : direct,
                        removed ? "Session ended" : "Logout matched (no active session)");
            }
            if (!logoutRejection.isEmpty()) {
                return new Outcome(direct, SessionActivity.EventType.LOGOUT_REJECTED,
                        direct.isEmpty() ? existing.user : direct, logoutRejection);
            }
            if (!direct.isEmpty() || !loginRejection.isEmpty()) {
                return new Outcome(direct, SessionActivity.EventType.LOGIN_REJECTED, direct,
                        "Overlapping session transition");
            }
            return new Outcome(direct, null, "", "");
        }
        long ttl = profile.settings().sessionMinutes() * 60_000L;
        Session expiredSession = null;
        String expiredReason = "";
        if (existing != null && expired(existing, now, ttl)) {
            expiredSession = existing;
            expiredReason = "Idle timeout exceeded";
            removeSession(ANY_COOKIE_KEY);
            existing = null;
        }
        String previous = existing == null || newLogin ? "" : existing.user;
        String label = direct.isEmpty() ? previous : direct;
        if (loggedOut) {
            Session removed = removeSession(ANY_COOKIE_KEY);
            String user = !label.isEmpty() ? label : expiredSession != null ? expiredSession.user : "";
            return new Outcome(label, SessionActivity.EventType.LOGOUT_CONFIRMED, user,
                    removed != null ? "Session ended" : "Logout matched (no active session)");
        }
        if (newLogin && direct.isEmpty()) {
            return loginRejection.isEmpty()
                    ? new Outcome("", null, "", "")
                    : new Outcome("", SessionActivity.EventType.LOGIN_REJECTED, "", loginRejection);
        }
        if (!label.isEmpty()) {
            boolean reusingExisting = existing != null && !newLogin && existing.user.equals(label);
            long id = reusingExisting ? existing.id : nextSessionNumber++;
            long available = reusingExisting ? existing.availableAt : responseTime;
            long lastSeen = existing == null ? Math.max(now, available) : Math.max(existing.lastSeen, Math.max(now, available));
            long startedAt = reusingExisting ? existing.startedAt : Math.max(now, available);
            long count = reusingExisting ? existing.labeledCount + 1 : 1;
            var service = request.httpService();
            String host = reusingExisting ? existing.host : (service == null ? "" : service.host().toLowerCase(Locale.ROOT));
            int port = reusingExisting ? existing.port : (service == null ? 0 : service.port());
            boolean secure = reusingExisting ? existing.secure : (service != null && service.secure());
            putSession(ANY_COOKIE_KEY, new Session(id, label, startedAt, lastSeen, Long.MAX_VALUE, available, count,
                    host, port, secure));
            if (!logoutRejection.isEmpty()) {
                return new Outcome(label, SessionActivity.EventType.LOGOUT_REJECTED, label, logoutRejection);
            }
            if (!direct.isEmpty() && !reusingExisting) {
                return new Outcome(label, SessionActivity.EventType.LOGIN_MATCHED, label,
                        "Session #" + id + " started (cookie ignored)");
            }
            return new Outcome(label, SessionActivity.EventType.SESSION_LABELED, label,
                    "Inherited from session #" + id);
        }
        if (!logoutRejection.isEmpty()) {
            return new Outcome("", SessionActivity.EventType.LOGOUT_REJECTED,
                    expiredSession == null ? "" : expiredSession.user, logoutRejection);
        }
        if (expiredSession != null) {
            return new Outcome("", SessionActivity.EventType.SESSION_EXPIRED, expiredSession.user, expiredReason);
        }
        return new Outcome("", null, "", "");
    }

    private synchronized Outcome correlate(CaptureProfile.Compiled profile, HttpRequest request,
                                           HttpResponse response, String direct, long now, long responseTime,
                                           boolean newLogin, boolean loggedOut, String logoutRejection,
                                           String loginRejection) {
        String name = profile.settings().sessionCookie();
        long ttl = profile.settings().sessionMinutes() * 60_000L;
        var incoming = Cookies.fields(request, false, name).stream()
                .map(Cookies.Field::value).filter(value -> !value.isEmpty()).distinct().toList();
        var updates = normalizeUpdates(Cookies.fields(response, true, name), responseTime);
        if (incoming.size() > 1 && !newLogin) {
            SessionKey resolved = resolveIncomingKey(request, incoming, now, ttl);
            if (resolved != null) {
                incoming = List.of(resolved.cookie());
            }
        }
        if (incoming.size() > 1 || updates.size() > 1) {
            boolean removed = false;
            if (newLogin || loggedOut || !updates.isEmpty()) {
                for (String value : incoming) {
                    if (removeSession(sessionKey(request, value)) != null) removed = true;
                }
                for (var update : updates) {
                    if (removeSession(sessionKey(request, update.value())) != null) removed = true;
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
            // Overlapping transitions can disagree about who owns a cookie. Wait for a later login to re-establish it,
            // but do not discard an active session when a concurrent request merely receives the same cookie value.
            boolean sameCookieRefresh = !newLogin && !loggedOut
                    && existing != null && now < existing.availableAt
                    && destination == null
                    && (update == null || newKey != null && newKey.equals(key) && !update.expiredAt(responseTime));
            boolean removed = false;
            String affectedUser = existing != null ? existing.user : destination.user;
            if (!sameCookieRefresh && (newLogin || loggedOut || update != null)) {
                if (removeSession(key) != null) removed = true;
                if (removeSession(newKey) != null) removed = true;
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
        Session expiredSession = null;
        String expiredReason = "";
        if (existing != null && expired(existing, now, ttl)) {
            expiredSession = existing;
            expiredReason = now >= existing.expiresAt ? "Cookie expired" : "Idle timeout exceeded";
            removeSession(key);
            existing = null;
        }
        String previous = existing == null || newLogin ? "" : existing.user;
        String label = direct.isEmpty() ? previous : direct;
        boolean conflictingRotation = !newLogin && !label.isEmpty() && destination != null
                && !expired(destination, now, ttl) && !destination.user.equals(label);
        if (loggedOut || conflictingRotation || update != null && update.expiredAt(responseTime) || newLogin && direct.isEmpty()) {
            Session removedPrimary = removeSession(key);
            Session removedNew = removeSession(newKey);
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
            removeSession(newKey);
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
                removeSession(key);
            }
            SessionKey current = newKey == null ? key : newKey;
            if (current != null) {
                boolean reusingExisting = existing != null && !newLogin && existing.user.equals(label);
                long expiry = update != null ? update.expiryAt(responseTime) : existing == null ? Long.MAX_VALUE : existing.expiresAt;
                long available = !reusingExisting || rotated ? responseTime : existing.availableAt;
                long lastSeen = existing == null ? Math.max(now, available) : Math.max(existing.lastSeen, Math.max(now, available));
                long id = reusingExisting ? existing.id : nextSessionNumber++;
                long startedAt = reusingExisting ? existing.startedAt : Math.max(now, available);
                long count = reusingExisting ? existing.labeledCount + 1 : 1;
                putSession(current, new Session(id, label, startedAt, lastSeen, expiry, available, count,
                        current.host, current.port, current.secure));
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

    private SessionKey resolveIncomingKey(HttpRequest request, List<String> incoming, long now, long ttl) {
        return resolveKey(sessions, request, incoming, now, ttl);
    }

    private SessionKey resolveVisibleKey(HttpRequest request, List<String> incoming, long now, long ttl) {
        return resolveKey(visibleSessions, request, incoming, now, ttl);
    }

    private static SessionKey resolveKey(Map<SessionKey, Session> map, HttpRequest request, List<String> incoming,
                                         long now, long ttl) {
        if (incoming.size() == 1) {
            return sessionKey(request, incoming.get(0));
        }
        SessionKey match = null;
        for (String value : incoming) {
            SessionKey candidate = sessionKey(request, value);
            if (candidate == null) continue;
            Session session = map.get(candidate);
            if (session == null || expired(session, now, ttl)) continue;
            if (match != null) {
                return null;
            }
            match = candidate;
        }
        return match;
    }

    private static List<Cookies.Field> normalizeUpdates(List<Cookies.Field> rawUpdates, long responseTime) {
        if (rawUpdates.size() <= 1) {
            return rawUpdates;
        }
        var activeByValue = new LinkedHashMap<String, Cookies.Field>();
        Cookies.Field firstExpired = null;
        for (var field : rawUpdates) {
            if (field.expiredAt(responseTime)) {
                if (firstExpired == null) firstExpired = field;
            } else {
                activeByValue.put(field.value(), field);
            }
        }
        if (!activeByValue.isEmpty()) {
            return new ArrayList<>(activeByValue.values());
        }
        return firstExpired == null ? List.of() : List.of(firstExpired);
    }

    private static SessionKey sessionKey(HttpRequest request, String cookie) {
        var service = request.httpService();
        return cookie.isEmpty() || service == null ? null : new SessionKey(service.host().toLowerCase(Locale.ROOT), service.port(), service.secure(), cookie);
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
    private record Session(long id, String user, long startedAt, long lastSeen, long expiresAt, long availableAt,
                           long labeledCount, String host, int port, boolean secure) {}
}
