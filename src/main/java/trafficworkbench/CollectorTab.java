package trafficworkbench;

import burp.api.montoya.MontoyaApi;

import javax.swing.*;
import java.awt.*;
import java.util.List;
import java.util.function.Supplier;

final class CollectorTab {
    private final JPanel root = new JPanel(new BorderLayout(0, 8));
    private final MontoyaApi api;
    private final SearchContextMenu menu;
    private final Supplier<CaptureProfile> profile;
    private final WorkbenchSettingsPanel.SaveProfile saveProfile;
    private final SessionActivity activity;
    private final Supplier<List<SessionActivity.ActiveSession>> activeSessions;
    private final JLabel status = new JLabel(" ");
    private boolean closed;
    private UserDirectoryPanel users;
    private SessionsPanel sessions;

    CollectorTab(MontoyaApi api, SearchContextMenu menu,
                 Supplier<CaptureProfile> profile, WorkbenchSettingsPanel.SaveProfile saveProfile) {
        this(api, menu, profile, saveProfile, new SessionActivity(), List::of);
    }

    CollectorTab(MontoyaApi api, SearchContextMenu menu,
                 Supplier<CaptureProfile> profile, WorkbenchSettingsPanel.SaveProfile saveProfile,
                 SessionActivity activity, Supplier<List<SessionActivity.ActiveSession>> activeSessions) {
        this.api = api;
        this.menu = menu;
        this.profile = profile;
        this.saveProfile = saveProfile;
        this.activity = activity;
        this.activeSessions = activeSessions;
        build();
        api.userInterface().applyThemeToComponent(root);
    }

    Component uiComponent() { return root; }

    void profileUpdated() {
        if (closed) return;
        updateStatus();
        if (sessions != null) sessions.refresh();
    }

    void close() {
        SwingUtilities.invokeLater(() -> {
            closed = true;
            if (users != null) users.cancel();
            if (sessions != null) sessions.close();
        });
    }

    private void build() {
        root.setBorder(BorderFactory.createEmptyBorder(12, 14, 12, 14));
        JPanel toolbar = new JPanel();
        toolbar.setLayout(new BoxLayout(toolbar, BoxLayout.Y_AXIS));

        var heading = new JPanel(new BorderLayout(8, 0));
        heading.setBorder(BorderFactory.createEmptyBorder(3, 0, 8, 0));
        JLabel title = new JLabel(TrafficWorkbench.NAME);
        title.setFont(title.getFont().deriveFont(Font.BOLD, title.getFont().getSize2D() + 5));
        heading.add(title, BorderLayout.WEST);

        var release = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        release.add(new JLabel(BuildInfo.release()));
        JButton info = new JButton("Info");
        info.addActionListener(event -> BuildInfo.show(root, api.logging()));
        release.add(info);
        heading.add(release, BorderLayout.EAST);
        toolbar.add(heading);

        JPanel searchRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        JButton searchTraffic = new JButton("Search traffic…");
        searchTraffic.setToolTipText("Search Proxy history, Target Site Map, Scanner findings, and Organizer.");
        searchTraffic.addActionListener(event -> menu.open(ExtractDialog.Dataset.ALL, ExtractDialog.Context.empty()));
        JButton cookies = new JButton("Trace a cookie…");
        cookies.addActionListener(event -> menu.openCookieTrace(null, null));
        JButton historyLabels = new JButton("Label history…");
        historyLabels.addActionListener(event -> menu.openHistoryLabeler(null));
        for (var button : List.of(searchTraffic, cookies, historyLabels)) searchRow.add(button);
        toolbar.add(searchRow);
        root.add(toolbar, BorderLayout.NORTH);

        sessions = new SessionsPanel(profile, saveProfile, activity, activeSessions,
                () -> menu.openHistoryLabeler(null), api.logging());

        var userView = new JPanel(new BorderLayout());
        var browseUser = new JButton("Browse user traffic");
        users = new UserDirectoryPanel(new TrafficCatalog(api), profile, browseUser, api.logging());
        browseUser.addActionListener(event -> menu.open(ExtractDialog.Dataset.ALL,
                ExtractDialog.Context.forUser(users.selectedUser())));
        userView.add(users, BorderLayout.CENTER);
        var userActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 4));
        userActions.add(browseUser);
        userView.add(userActions, BorderLayout.SOUTH);

        var views = new JTabbedPane();
        views.addTab("Sessions", sessions);
        views.addTab("Users", userView);
        views.addChangeListener(event -> {
            if (views.getSelectedComponent() == sessions) sessions.refresh();
            if (views.getSelectedComponent() == userView) users.refresh(users.selectedUser());
        });
        root.add(views, BorderLayout.CENTER);

        var footer = new JPanel(new BorderLayout());
        footer.setBorder(BorderFactory.createEmptyBorder(4, 2, 0, 2));
        footer.add(status, BorderLayout.WEST);
        root.add(footer, BorderLayout.SOUTH);
        updateStatus();
    }

    private void updateStatus() {
        CaptureProfile current = profile.get();
        String labeling = !current.hasLabelRule()
                ? "No login rule configured · Use Label history or Burp Settings → Extensions → HTTP Traffic Workbench"
                : current.annotate()
                ? "Live Proxy labeling on" + (current.logout().configured() ? " (login + logout)" : " (login)")
                        + " · Settings in Burp Settings → Extensions"
                : "Rule saved (live labeling off) · Settings in Burp Settings → Extensions";
        status.setText(labeling);
    }
}
