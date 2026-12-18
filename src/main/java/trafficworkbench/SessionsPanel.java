package trafficworkbench;

import burp.api.montoya.logging.Logging;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import java.awt.*;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

final class SessionsPanel extends JPanel {
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneId.systemDefault());
    private static final DateTimeFormatter SHORT_TIME = DateTimeFormatter.ofPattern("HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    enum EventFilter {
        ALL("All events"),
        LOGIN("Login"),
        LOGOUT("Logout"),
        REJECTED("Rejected"),
        LIFECYCLE("Session lifecycle");

        private final String label;
        EventFilter(String label) { this.label = label; }
        @Override public String toString() { return label; }

        boolean matches(SessionActivity.Event event) {
            return switch (this) {
                case ALL -> true;
                case LOGIN -> event.type().category() == SessionActivity.Category.LOGIN;
                case LOGOUT -> event.type().category() == SessionActivity.Category.LOGOUT;
                case REJECTED -> event.type().rejected();
                case LIFECYCLE -> event.type().category() == SessionActivity.Category.LIFECYCLE;
            };
        }
    }

    private final Supplier<CaptureProfile> profile;
    private final WorkbenchSettingsPanel.SaveProfile saveProfile;
    private final SessionActivity activity;
    private final Supplier<List<SessionActivity.ActiveSession>> activeSessions;
    private final Runnable openLabelHistory;
    private final Logging logging;

    private final JLabel stateValue = plainLabel();
    private final JLabel scopeValue = plainLabel();
    private final JLabel loginValue = plainLabel();
    private final JLabel logoutValue = plainLabel();
    private final JLabel feedback = plainLabel();
    private final JButton toggleLive = new JButton("Enable live labeling");
    private final JLabel countersLabel = plainLabel();
    private final JComboBox<EventFilter> eventFilter = new JComboBox<>(EventFilter.values());

    private final SessionsModel sessionsModel = new SessionsModel();
    private final JTable sessionsTable = new JTable(sessionsModel);
    private final CardLayout sessionsLayout = new CardLayout();
    private final JPanel sessionsCards = new JPanel(sessionsLayout);
    private final JLabel sessionsEmpty = new JLabel("No active tracked sessions.", SwingConstants.CENTER);

    private final EventsModel eventsModel = new EventsModel();
    private final JTable eventsTable = new JTable(eventsModel);
    private final CardLayout eventsLayout = new CardLayout();
    private final JPanel eventsCards = new JPanel(eventsLayout);
    private final JLabel eventsEmpty = new JLabel("No login or logout events recorded yet.", SwingConstants.CENTER);

    private final AtomicBoolean refreshQueued = new AtomicBoolean();
    private final Timer debounce = new Timer(250, event -> {
        refreshQueued.set(false);
        refresh();
    });
    private boolean busy;
    private boolean closed;
    private List<SessionActivity.Event> allEvents = List.of();

    SessionsPanel(Supplier<CaptureProfile> profile, WorkbenchSettingsPanel.SaveProfile saveProfile,
                  SessionActivity activity, Supplier<List<SessionActivity.ActiveSession>> activeSessions,
                  Runnable openLabelHistory, Logging logging) {
        super(new BorderLayout(0, 8));
        this.profile = profile;
        this.saveProfile = saveProfile;
        this.activity = activity;
        this.activeSessions = activeSessions;
        this.openLabelHistory = openLabelHistory;
        this.logging = logging;
        build();
        debounce.setRepeats(false);
        activity.setListener(() -> {
            if (refreshQueued.compareAndSet(false, true)) {
                SwingUtilities.invokeLater(() -> {
                    if (!closed) debounce.start();
                });
            }
        });
        refresh();
    }

    void close() {
        activity.setListener(() -> {});
        closed = true;
        debounce.stop();
    }

    private void build() {
        setBorder(BorderFactory.createEmptyBorder(8, 2, 2, 2));

        JPanel ruleCard = new JPanel(new BorderLayout(0, 6));
        ruleCard.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createTitledBorder("Active login and logout rule"),
                BorderFactory.createEmptyBorder(4, 8, 6, 8)));

        JPanel summaryRows = Dialogs.stack(4,
                Dialogs.alignedField("Status", stateValue, "Logout rule"),
                Dialogs.alignedField("Scope", scopeValue, "Logout rule"),
                Dialogs.alignedField("Login rule", loginValue, "Logout rule"),
                Dialogs.alignedField("Logout rule", logoutValue, "Logout rule"));
        ruleCard.add(summaryRows, BorderLayout.CENTER);

        JPanel ruleActions = new JPanel(new BorderLayout(8, 0));
        ruleActions.setBorder(BorderFactory.createEmptyBorder(4, 0, 0, 0));
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        JButton editWizard = new JButton("Label history…");
        editWizard.addActionListener(event -> openLabelHistory.run());
        toggleLive.addActionListener(event -> toggleLiveLabeling());
        for (var button : List.of(toggleLive, editWizard)) buttons.add(button);
        ruleActions.add(buttons, BorderLayout.WEST);
        ruleActions.add(feedback, BorderLayout.CENTER);
        ruleCard.add(ruleActions, BorderLayout.SOUTH);

        JPanel activityHeader = new JPanel(new BorderLayout(8, 4));
        activityHeader.setBorder(BorderFactory.createEmptyBorder(2, 2, 2, 2));
        activityHeader.add(countersLabel, BorderLayout.WEST);
        JPanel activityControls = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        eventFilter.addActionListener(event -> applyEventFilter());
        JButton refreshButton = new JButton("Refresh");
        refreshButton.addActionListener(event -> refresh());
        JButton clearButton = new JButton("Clear activity");
        clearButton.addActionListener(event -> {
            activity.clear();
            feedback.setText("Local activity log cleared.");
        });
        activityControls.add(ExtractDialog.labeled("Filter", eventFilter));
        activityControls.add(refreshButton);
        activityControls.add(clearButton);
        activityHeader.add(activityControls, BorderLayout.EAST);

        JPanel top = new JPanel(new BorderLayout(0, 6));
        top.add(ruleCard, BorderLayout.NORTH);
        top.add(activityHeader, BorderLayout.SOUTH);
        add(top, BorderLayout.NORTH);

        sessionsTable.setFillsViewportHeight(true);
        sessionsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        Dialogs.usePlainTableText(sessionsTable);
        sessionsTable.getColumnModel().getColumn(0).setPreferredWidth(130);
        sessionsTable.getColumnModel().getColumn(1).setPreferredWidth(160);
        sessionsTable.getColumnModel().getColumn(2).setPreferredWidth(100);
        sessionsTable.getColumnModel().getColumn(3).setPreferredWidth(65);
        sessionsTable.getColumnModel().getColumn(4).setPreferredWidth(130);
        sessionsTable.getColumnModel().getColumn(5).setPreferredWidth(130);
        sessionsTable.getColumnModel().getColumn(6).setPreferredWidth(140);
        sessionsTable.getColumnModel().getColumn(7).setPreferredWidth(70);
        sessionsEmpty.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        sessionsCards.add(new JScrollPane(sessionsTable), "table");
        sessionsCards.add(sessionsEmpty, "empty");
        JPanel sessionsSection = new JPanel(new BorderLayout());
        sessionsSection.setBorder(BorderFactory.createTitledBorder("Active tracked sessions (cookie values hidden)"));
        sessionsSection.add(sessionsCards, BorderLayout.CENTER);

        eventsTable.setFillsViewportHeight(true);
        eventsTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        Dialogs.usePlainTableText(eventsTable);
        eventsTable.getColumnModel().getColumn(0).setPreferredWidth(75);
        eventsTable.getColumnModel().getColumn(1).setPreferredWidth(120);
        eventsTable.getColumnModel().getColumn(2).setPreferredWidth(115);
        eventsTable.getColumnModel().getColumn(3).setPreferredWidth(60);
        eventsTable.getColumnModel().getColumn(4).setPreferredWidth(175);
        eventsTable.getColumnModel().getColumn(5).setPreferredWidth(50);
        eventsTable.getColumnModel().getColumn(6).setPreferredWidth(260);
        eventsEmpty.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        eventsCards.add(new JScrollPane(eventsTable), "table");
        eventsCards.add(eventsEmpty, "empty");
        JPanel eventsSection = new JPanel(new BorderLayout());
        eventsSection.setBorder(BorderFactory.createTitledBorder("Recent login and logout activity (in-memory only)"));
        eventsSection.add(eventsCards, BorderLayout.CENTER);

        JSplitPane split = ExchangeView.split(JSplitPane.VERTICAL_SPLIT, sessionsSection, eventsSection, .38);
        add(split, BorderLayout.CENTER);
    }

    void refresh() {
        if (closed) return;
        CaptureProfile current = profile.get();
        updateRuleSummary(current);

        List<SessionActivity.ActiveSession> sessions = activeSessions.get();
        sessionsModel.update(sessions, current.sessionMinutes());
        if (sessions.isEmpty()) {
            sessionsEmpty.setText(!current.hasLabelRule()
                    ? "No login rule configured. Use Label history or Burp Settings → Extensions to define one."
                    : !current.tracksSessions()
                    ? "No session cookie configured. Each matching message is labeled independently."
                    : !current.annotate()
                    ? "Live labeling is off. Enable live labeling to track active sessions."
                    : "No active tracked sessions yet. Matching logins will appear here.");
            sessionsLayout.show(sessionsCards, "empty");
        } else {
            sessionsLayout.show(sessionsCards, "table");
        }

        var snapshot = activity.snapshot();
        var counters = snapshot.counters();
        countersLabel.setText("Active sessions: " + sessions.size()
                + " · Logins: " + counters.loginsMatched()
                + (counters.loginsRejected() == 0 ? "" : " (" + counters.loginsRejected() + " rejected)")
                + " · Logouts: " + counters.logoutsConfirmed()
                + (counters.logoutsRejected() == 0 ? "" : " (" + counters.logoutsRejected() + " rejected)")
                + " · Labeled requests: " + counters.requestsLabeled()
                + (counters.sessionsRotated() == 0 ? "" : " · Rotated: " + counters.sessionsRotated())
                + (counters.sessionsExpired() == 0 ? "" : " · Expired: " + counters.sessionsExpired()));

        allEvents = snapshot.events();
        applyEventFilter();
    }

    private void applyEventFilter() {
        var filter = (EventFilter) eventFilter.getSelectedItem();
        List<SessionActivity.Event> filtered = filter == null || filter == EventFilter.ALL
                ? allEvents
                : allEvents.stream().filter(filter::matches).toList();
        eventsModel.update(filtered);
        if (filtered.isEmpty()) {
            eventsEmpty.setText(allEvents.isEmpty()
                    ? "No login or logout events recorded yet."
                    : "No recorded events match the selected filter.");
            eventsLayout.show(eventsCards, "empty");
        } else {
            eventsLayout.show(eventsCards, "table");
        }
    }

    private void updateRuleSummary(CaptureProfile current) {
        boolean configured = current.hasLabelRule();
        if (!configured) {
            stateValue.setText("Not configured");
        } else if (current.annotate()) {
            stateValue.setText("Live labeling on · Adding notes to Proxy history (existing notes preserved)");
        } else {
            stateValue.setText("Rule saved · Live labeling off (click Enable live labeling to track new Proxy traffic)");
        }

        scopeValue.setText(formatScope(current));
        loginValue.setText(formatLoginRule(current));
        logoutValue.setText(formatLogoutRule(current));

        toggleLive.setText(current.annotate() ? "Disable live labeling" : "Enable live labeling");
        boolean canToggle = !busy && (current.annotate() || configured);
        toggleLive.setEnabled(canToggle);
    }

    static String formatScope(CaptureProfile current) {
        StringBuilder sb = new StringBuilder();
        if (current.inScope()) sb.append("Burp scope");
        if (!current.hosts().isBlank()) {
            if (!sb.isEmpty()) sb.append(" · ");
            sb.append("Hosts: ").append(current.hosts());
        }
        if (sb.isEmpty()) sb.append("No host or scope selected");
        if (!current.path().isBlank()) {
            sb.append(" · Path filter: ").append(CaptureProfile.readablePath(current.path()));
        }
        sb.append(" · Idle timeout: ")
                .append(current.sessionMinutes() == 0 ? "none" : current.sessionMinutes() + " min")
                .append(" · Note prefix: ").append(current.notePrefix());
        return sb.toString();
    }

    static String formatLoginRule(CaptureProfile current) {
        if (!current.hasLabelRule()) return "Not configured";
        StringBuilder sb = new StringBuilder();
        if (!current.identityMethod().isBlank()) {
            sb.append(current.identityMethod()).append(' ');
        }
        if (!current.identityPath().isBlank()) {
            sb.append(CaptureProfile.readablePath(current.identityPath()));
        } else if (current.identityMethod().isBlank()) {
            sb.append("Any matching route");
        } else {
            sb.append("(any path)");
        }
        sb.append(" · ").append(current.source())
                .append(" · ").append(current.locator()).append(": ").append(current.expression());
        if (!current.identityRequestBody().isBlank()) {
            sb.append(" · Body regex: ").append(current.identityRequestBody());
        }
        sb.append(" · Cookie: ")
                .append(current.ignoreSessionCookie() ? "ignored (active user until logout)"
                        : current.sessionCookie().isBlank() ? "none (stateless)" : current.sessionCookie());
        return sb.toString();
    }

    static String formatLogoutRule(CaptureProfile current) {
        LogoutRule logout = current.logout();
        if (!logout.configured()) return "Not configured";
        StringBuilder sb = new StringBuilder();
        if (!logout.method().isBlank()) sb.append(logout.method()).append(' ');
        sb.append(CaptureProfile.readablePath(logout.path()));
        sb.append(" · Status: ").append(logout.statuses().isBlank() ? "2xx, 3xx" : logout.statuses());
        if (!logout.requestBody().isBlank()) {
            sb.append(" · Req body: ").append(logout.requestBody());
        }
        if (!logout.responseBody().isBlank()) {
            sb.append(" · Resp body: ").append(logout.responseBody());
        }
        return sb.toString();
    }

    private void toggleLiveLabeling() {
        if (busy) return;
        CaptureProfile current = profile.get();
        CaptureProfile updated = new CaptureProfile(
                current.inScope(), current.hosts(), current.path(), !current.annotate(),
                current.source(), current.locator(), current.expression(), current.notePrefix(),
                current.sessionCookie(), current.logout(), current.identityPath(),
                current.identityMethod(), current.identityRequestBody(),
                current.sessionMinutes(), current.ignoreSessionCookie());
        try {
            updated.compile();
        } catch (IllegalArgumentException ex) {
            feedback.setText(ex.getMessage());
            return;
        }
        busy = true;
        toggleLive.setEnabled(false);
        feedback.setText("Updating profile…");
        var logged = new AtomicBoolean();
        new SwingWorker<CaptureProfile, Void>() {
            @Override protected CaptureProfile doInBackground() throws Exception {
                try {
                    saveProfile.save(updated);
                    return updated;
                } catch (Exception ex) {
                    if (!isCancelled() && logged.compareAndSet(false, true) && logging != null) {
                        logging.logToError("Could not update live labeling profile.", ex);
                    }
                    throw ex;
                }
            }

            @Override protected void done() {
                if (closed) return;
                busy = false;
                try {
                    CaptureProfile saved = get();
                    feedback.setText(saved.annotate()
                            ? "Live Proxy labeling enabled."
                            : "Live Proxy labeling disabled.");
                } catch (CancellationException ignored) {
                    feedback.setText("Profile update cancelled.");
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    feedback.setText("Operation interrupted.");
                } catch (ExecutionException ex) {
                    if (logged.compareAndSet(false, true) && logging != null) {
                        logging.logToError("Could not update live labeling profile.", ex.getCause());
                    }
                    feedback.setText("Could not update profile: " + ex.getCause().getMessage());
                }
                refresh();
            }
        }.execute();
    }

    private static JLabel plainLabel() {
        var label = new JLabel(" ");
        label.putClientProperty("html.disable", Boolean.TRUE);
        return label;
    }

    private static final class SessionsModel extends AbstractTableModel {
        private static final String[] COLUMNS = {
                "User", "Host", "Cookie", "Session", "Started", "Last seen", "Expires", "Labeled"
        };
        private List<SessionActivity.ActiveSession> rows = List.of();
        private int idleMinutes;

        void update(List<SessionActivity.ActiveSession> rows, int idleMinutes) {
            this.rows = rows;
            this.idleMinutes = idleMinutes;
            fireTableDataChanged();
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return COLUMNS.length; }
        @Override public String getColumnName(int col) { return COLUMNS[col]; }

        @Override public Object getValueAt(int row, int col) {
            var session = rows.get(row);
            return switch (col) {
                case 0 -> session.user().isEmpty() ? "—" : session.user();
                case 1 -> session.host() + (defaultPort(session) ? "" : ":" + session.port());
                case 2 -> session.cookieName();
                case 3 -> "#" + session.sessionNumber();
                case 4 -> TIME.format(Instant.ofEpochMilli(session.startedAt()));
                case 5 -> TIME.format(Instant.ofEpochMilli(session.lastSeenAt()));
                case 6 -> session.expiresAt() == Long.MAX_VALUE
                        ? (idleMinutes > 0 ? "Idle (" + idleMinutes + " min)" : "No timeout")
                        : TIME.format(Instant.ofEpochMilli(session.expiresAt()));
                default -> Long.toString(session.labeledCount());
            };
        }

        private static boolean defaultPort(SessionActivity.ActiveSession session) {
            return session.secure() && session.port() == 443 || !session.secure() && session.port() == 80;
        }
    }

    private static final class EventsModel extends AbstractTableModel {
        private static final String[] COLUMNS = {"Time", "Event", "User", "Method", "Path", "HTTP", "Detail"};
        private List<SessionActivity.Event> rows = List.of();

        void update(List<SessionActivity.Event> rows) {
            this.rows = rows;
            fireTableDataChanged();
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return COLUMNS.length; }
        @Override public String getColumnName(int col) { return COLUMNS[col]; }

        @Override public Object getValueAt(int row, int col) {
            var event = rows.get(row);
            return switch (col) {
                case 0 -> SHORT_TIME.format(Instant.ofEpochMilli(event.time()));
                case 1 -> event.type().label();
                case 2 -> event.user().isEmpty() ? "—" : event.user();
                case 3 -> event.method().isEmpty() ? "—" : event.method();
                case 4 -> event.path().isEmpty() ? "—" : event.path();
                case 5 -> event.status() == 0 ? "—" : Integer.toString(event.status());
                default -> event.detail();
            };
        }
    }
}
