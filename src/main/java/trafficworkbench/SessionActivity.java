package trafficworkbench;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Objects;

final class SessionActivity {
    static final int MAX_EVENTS = 300;

    enum EventType {
        LOGIN_MATCHED("Login matched", Category.LOGIN),
        LOGIN_REJECTED("Login rejected", Category.LOGIN),
        LOGOUT_CONFIRMED("Logout confirmed", Category.LOGOUT),
        LOGOUT_REJECTED("Logout rejected", Category.LOGOUT),
        SESSION_ROTATED("Session rotated", Category.LIFECYCLE),
        SESSION_EXPIRED("Session expired", Category.LIFECYCLE),
        SESSION_CONFLICT("Session conflict", Category.LIFECYCLE),
        SESSION_LABELED("Session labeled", Category.LIFECYCLE);

        private final String label;
        private final Category category;

        EventType(String label, Category category) {
            this.label = label;
            this.category = category;
        }

        String label() {
            return label;
        }

        Category category() {
            return category;
        }

        boolean rejected() {
            return this == LOGIN_REJECTED || this == LOGOUT_REJECTED || this == SESSION_CONFLICT;
        }
    }

    enum Category {
        LOGIN, LOGOUT, LIFECYCLE
    }

    record Event(long time, EventType type, String user, String host, String method, String path,
                 int status, String cookieName, String detail) {}

    record ActiveSession(long sessionNumber, String user, String host, int port, boolean secure,
                         String cookieName, long startedAt, long lastSeenAt, long expiresAt, long labeledCount) {}

    record Counters(long loginsMatched, long loginsRejected, long logoutsConfirmed, long logoutsRejected,
                    long requestsLabeled, long sessionsRotated, long sessionsExpired, long sessionsConflicted) {}

    record Snapshot(Counters counters, List<Event> events, long updatedAt) {}

    private final Deque<Event> events = new ArrayDeque<>(MAX_EVENTS);
    private volatile Runnable listener = () -> {};
    private long loginsMatched;
    private long loginsRejected;
    private long logoutsConfirmed;
    private long logoutsRejected;
    private long requestsLabeled;
    private long sessionsRotated;
    private long sessionsExpired;
    private long sessionsConflicted;
    private long updatedAt;

    void setListener(Runnable listener) {
        this.listener = listener == null ? () -> {} : listener;
    }

    void recordEvent(long time, EventType type, String user, String host, String method, String path,
                     int status, String cookieName, String detail) {
        if (type == null) return;
        synchronized (this) {
            switch (type) {
                case LOGIN_MATCHED -> loginsMatched++;
                case LOGIN_REJECTED -> loginsRejected++;
                case LOGOUT_CONFIRMED -> logoutsConfirmed++;
                case LOGOUT_REJECTED -> logoutsRejected++;
                case SESSION_ROTATED -> sessionsRotated++;
                case SESSION_EXPIRED -> sessionsExpired++;
                case SESSION_CONFLICT -> sessionsConflicted++;
                case SESSION_LABELED -> {
                    requestsLabeled++;
                    updatedAt = Math.max(updatedAt, time);
                }
            }
            if (type != EventType.SESSION_LABELED) {
                if (events.size() >= MAX_EVENTS) {
                    events.removeLast();
                }
                events.addFirst(new Event(time, type, clean(user), clean(host), clean(method),
                        clean(path), Math.max(0, status), clean(cookieName), clean(detail)));
                updatedAt = Math.max(updatedAt, time);
            }
        }
        listener.run();
    }

    void recordLabeled(long time) {
        synchronized (this) {
            requestsLabeled++;
            updatedAt = Math.max(updatedAt, time);
        }
        listener.run();
    }

    void notifyChanged() {
        listener.run();
    }

    void clear() {
        synchronized (this) {
            events.clear();
            loginsMatched = 0;
            loginsRejected = 0;
            logoutsConfirmed = 0;
            logoutsRejected = 0;
            requestsLabeled = 0;
            sessionsRotated = 0;
            sessionsExpired = 0;
            sessionsConflicted = 0;
            updatedAt = 0;
        }
        listener.run();
    }

    synchronized Snapshot snapshot() {
        var counters = new Counters(loginsMatched, loginsRejected, logoutsConfirmed, logoutsRejected,
                requestsLabeled, sessionsRotated, sessionsExpired, sessionsConflicted);
        return new Snapshot(counters, new ArrayList<>(events), updatedAt);
    }

    private static String clean(String value) {
        return Objects.toString(value, "").strip();
    }
}
