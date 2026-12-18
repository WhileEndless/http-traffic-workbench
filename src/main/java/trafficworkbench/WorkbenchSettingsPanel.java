package trafficworkbench;

import burp.api.montoya.logging.Logging;
import burp.api.montoya.ui.settings.SettingsPanel;

import javax.swing.*;
import java.awt.*;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;

final class WorkbenchSettingsPanel implements SettingsPanel {
    @FunctionalInterface
    interface SaveProfile {
        void save(CaptureProfile profile) throws IOException;
    }

    private final JPanel root = new JPanel(new BorderLayout(0, 14));
    private final JCheckBox scope = new JCheckBox("Include requests in Burp target scope only");
    private final JTextField hosts = new JTextField(30);
    private final JTextField path = new JTextField(30);
    private final JCheckBox annotate = new JCheckBox("Add user notes to Proxy history");
    private final JComboBox<CaptureProfile.Source> source = new JComboBox<>(CaptureProfile.Source.values());
    private final JComboBox<CaptureProfile.Locator> locator = new JComboBox<>(CaptureProfile.Locator.values());
    private final JTextField expression = new JTextField(28);
    private final JTextField identityPath = new JTextField(28);
    private final JTextField identityMethod = new JTextField(10);
    private final JTextField identityRequestBody = new JTextField(28);
    private final JTextField prefix = new JTextField(28);
    private final JTextField cookie = new JTextField(28);
    private final JCheckBox ignoreCookie = new JCheckBox("Track active user without cookie (ignore Set-Cookie)");
    private final JSpinner sessionMinutes = new JSpinner(new SpinnerNumberModel(30, 0, 1440, 5));
    private final LogoutFields logout = new LogoutFields(false);
    private final JLabel status = new JLabel(" ");
    private final JButton save = new JButton("Save to project");
    private final JButton importButton = new JButton("Import profile…");
    private final JButton exportButton = new JButton("Export profile…");
    private final JButton test = new JButton("Test with body…");
    private final SaveProfile apply;
    private final Logging logging;
    private final AutoAnnotate autoAnnotate = new AutoAnnotate(annotate, expression);
    private volatile boolean closing;
    private boolean busy;
    private SwingWorker<?, ?> operation;

    WorkbenchSettingsPanel(CaptureProfile initial, SaveProfile apply, Logging logging) {
        this.apply = apply;
        this.logging = logging;
        setProfile(initial);
        build();
    }

    @Override
    public JComponent uiComponent() {
        return root;
    }

    @Override
    public Set<String> keywords() {
        return Set.of("HTTP Traffic Workbench", "Session", "User", "Label", "Login", "Logout", "Cookie", "Scope", "Profile");
    }

    void syncProfile(CaptureProfile profile) {
        if (closing || profile == null) return;
        SwingUtilities.invokeLater(() -> {
            if (closing || busy) return;
            setProfile(profile);
            status.setText(" ");
        });
    }

    void closeOnUnload() {
        closing = true;
        SwingUtilities.invokeLater(() -> {
            if (operation != null) operation.cancel(true);
        });
    }

    private void build() {
        root.setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));
        root.add(Dialogs.heading("HTTP Traffic Workbench",
                "Configure scope, user identifier extraction, session matching, and logout rules for this Burp project."),
                BorderLayout.NORTH);

        JPanel groups = new JPanel(new GridBagLayout());
        addGroup(groups, group("Scope and filtering",
                scope, row("Hostnames", hosts), row("Request path regex", path)), 0);
        addGroup(groups, group("User identifier",
                annotate, row("Source priority", source), row("Extraction method", locator),
                row("Field, header, or regex", expression), row("Extraction path regex", identityPath),
                row("Extraction HTTP method", identityMethod), row("Login request body regex", identityRequestBody),
                row("Note prefix", prefix)), 1);
        addGroup(groups, group("Session matching",
                row("Session cookie", cookie), ignoreCookie, row("Idle timeout (minutes)", sessionMinutes)), 2);
        addGroup(groups, group("Logout", logout.rows("Logout response body regex", true).toArray(JComponent[]::new)), 3);
        root.add(groups, BorderLayout.CENTER);

        hosts.setToolTipText("Comma-separated hostnames, such as app.example.test, api.example.test");
        path.setToolTipText("Leave blank for all paths. Use ^/api/ to match a path prefix.");
        expression.setToolTipText("Enter a value such as userId. A regex uses the first capture group.");
        cookie.setToolTipText("Enter a cookie name such as session_id. Leave blank to label each message independently.");
        ignoreCookie.setToolTipText("Label subsequent covered requests for the logged-in user until logout, next login, or idle timeout without relying on Cookie or Set-Cookie values.");
        ignoreCookie.addActionListener(event -> cookie.setEnabled(!ignoreCookie.isSelected()));
        identityMethod.setToolTipText("Enter an HTTP method such as POST. Leave blank for all methods.");
        identityPath.setToolTipText("Enter a full URL (https://...) or a path pattern such as ^/login$. Leave blank to search every matching path.");
        identityRequestBody.setToolTipText("Optional regex to identify the login operation on a shared route.");
        sessionMinutes.setToolTipText("The default is 30 minutes. Enter 0 for no timeout.");
        locator.addActionListener(event -> expression.setToolTipText(
                switch ((CaptureProfile.Locator) locator.getSelectedItem()) {
                    case FIELD -> "Enter a case-sensitive field name such as userId.";
                    case HEADER -> "Enter an HTTP header such as X-User-Id.";
                    case REGEX -> "Capture the identifier in the first group, as in user-id=(\\w+)";
                }));

        JPanel footer = new JPanel(new BorderLayout(0, 6));
        footer.add(status, BorderLayout.NORTH);
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.TRAILING, 5, 0));
        for (var button : List.of(importButton, exportButton, test, save)) actions.add(button);
        footer.add(actions, BorderLayout.SOUTH);
        root.add(footer, BorderLayout.SOUTH);

        save.addActionListener(event -> save());
        importButton.addActionListener(event -> transfer(true));
        exportButton.addActionListener(event -> transfer(false));
        test.addActionListener(event -> test());
    }

    private static JPanel group(String title, JComponent... fields) {
        var panel = new JPanel(new GridBagLayout());
        panel.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createTitledBorder(title),
                BorderFactory.createEmptyBorder(3, 5, 6, 5)));
        var constraints = new GridBagConstraints();
        constraints.weightx = 1;
        constraints.gridx = 0;
        constraints.fill = GridBagConstraints.HORIZONTAL;
        constraints.insets = new Insets(3, 9, 3, 9);
        for (int i = 0; i < fields.length; i++) {
            constraints.gridy = i;
            panel.add(fields[i], constraints);
        }
        return panel;
    }

    private static void addGroup(JPanel groups, JPanel group, int position) {
        var constraints = new GridBagConstraints();
        constraints.gridy = position;
        constraints.weightx = 1;
        constraints.anchor = GridBagConstraints.NORTH;
        constraints.fill = GridBagConstraints.HORIZONTAL;
        constraints.insets = new Insets(0, 0, 10, 2);
        groups.add(group, constraints);
    }

    private static JPanel row(String title, JComponent field) {
        return Dialogs.alignedField(title, field, "Login request body regex");
    }

    private Component dialogOwner() {
        Window owner = SwingUtilities.getWindowAncestor(root);
        return owner == null ? root : owner;
    }

    private void save() {
        if (busy) return;
        try {
            sessionMinutes.commitEdit();
            CaptureProfile profile = read();
            profile.compile();
            work("Saving…", () -> {
                apply.save(profile);
                return profile;
            }, result -> {
                autoAnnotate.saved(result);
                status.setText("Profile saved to this Burp project.");
            });
        } catch (java.text.ParseException ex) {
            status.setText("Enter a valid session timeout.");
        } catch (IllegalArgumentException ex) {
            status.setText(ex.getMessage());
        }
    }

    private void transfer(boolean importing) {
        if (busy) return;
        var chooser = Dialogs.fileChooser(importing, "profile");
        if (!importing) chooser.setSelectedFile(new java.io.File("http-traffic-workbench.properties"));
        int result = importing ? chooser.showOpenDialog(dialogOwner()) : chooser.showSaveDialog(dialogOwner());
        if (result != JFileChooser.APPROVE_OPTION) return;
        Path file = chooser.getSelectedFile().toPath();
        if (importing) {
            work("Reading profile…", () -> Persistence.importProfile(file), profile -> {
                setProfile(profile);
                status.setText("Profile loaded. Save it to the project to apply the settings.");
            });
        } else if (confirmReplace(file)) {
            try {
                var profile = read();
                profile.compile();
                work("Writing profile…", () -> {
                    Persistence.exportProfile(file, profile);
                    return file;
                }, written -> status.setText("Profile exported."));
            } catch (IllegalArgumentException ex) {
                status.setText(ex.getMessage());
            }
        }
    }

    private boolean confirmReplace(Path file) {
        return !Files.exists(file) || Dialogs.confirm(dialogOwner(),
                "Overwrite " + file.getFileName() + "?", "Overwrite file", "Overwrite");
    }

    private void test() {
        if (busy) return;
        try {
            var compiled = read().compile();
            if (compiled.settings().locator() == CaptureProfile.Locator.HEADER) {
                status.setText("Select Field name or Body regex to test against a message body.");
                return;
            }
            if (compiled.settings().expression().isBlank()) {
                status.setText("Enter a user identifier field or regex first.");
                expression.requestFocusInWindow();
                return;
            }
            JTextArea body = new JTextArea(10, 45);
            JTextField contentType = new JTextField();
            JPanel form = new JPanel(new BorderLayout(0, 6));
            form.add(row("Content-Type", contentType), BorderLayout.NORTH);
            form.add(new JScrollPane(body));
            body.getAccessibleContext().setAccessibleName("Sample body");
            if (!Dialogs.confirm(dialogOwner(), form, "Test identifier extraction", "Test body")) return;
            String sample = body.getText();
            if (sample.length() > 4 * 1024 * 1024) {
                status.setText("The sample body exceeds the size limit.");
                return;
            }
            String type = contentType.getText().strip();
            work("Searching for the identifier…", () -> compiled.identify(new Util.MessageText(sample, type, null,
                            java.nio.charset.StandardCharsets.UTF_8)),
                    label -> status.setText(label.isEmpty() ? "No unique user identifier was found."
                            : "Extracted value · " + label));
        } catch (IllegalArgumentException ex) {
            status.setText(ex.getMessage());
        }
    }

    private <T> void work(String message, Callable<T> task, java.util.function.Consumer<T> success) {
        if (closing) return;
        busy = true;
        status.setText(message);
        for (var button : List.of(save, importButton, exportButton, test)) button.setEnabled(false);
        var logged = new AtomicBoolean();
        operation = new SwingWorker<T, Void>() {
            @Override protected T doInBackground() throws Exception {
                try {
                    return task.call();
                } catch (Exception ex) {
                    if (!isCancelled() && logged.compareAndSet(false, true)) {
                        logging.logToError("Project settings operation failed.", ex);
                    }
                    throw ex;
                }
            }

            @Override protected void done() {
                operation = null;
                if (closing) return;
                busy = false;
                for (var button : List.of(save, importButton, exportButton, test)) button.setEnabled(true);
                try {
                    success.accept(get());
                } catch (CancellationException ignored) {
                    status.setText("Operation cancelled.");
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    status.setText("Operation interrupted.");
                } catch (ExecutionException ex) {
                    if (logged.compareAndSet(false, true)) {
                        logging.logToError("Project settings operation failed.", ex.getCause());
                    }
                    status.setText("The operation failed. " + ex.getCause().getMessage());
                }
            }
        };
        operation.execute();
    }

    private CaptureProfile read() {
        return new CaptureProfile(scope.isSelected(), hosts.getText().strip(), path.getText().strip(),
                annotate.isSelected(), (CaptureProfile.Source) source.getSelectedItem(),
                (CaptureProfile.Locator) locator.getSelectedItem(), expression.getText().strip(), prefix.getText().strip(),
                cookie.getText().strip(), logout.read(route -> CaptureProfile.pathRule(route, false)),
                CaptureProfile.pathRule(identityPath.getText().strip(), false),
                identityMethod.getText().strip().toUpperCase(java.util.Locale.ROOT), identityRequestBody.getText().strip(),
                (Integer) sessionMinutes.getValue(), ignoreCookie.isSelected());
    }

    private void setProfile(CaptureProfile profile) {
        autoAnnotate.load(profile, () -> {
            identityPath.setText(profile.identityPath());
            identityMethod.setText(profile.identityMethod());
            identityRequestBody.setText(profile.identityRequestBody());
            sessionMinutes.setValue(profile.sessionMinutes());
            scope.setSelected(profile.inScope());
            hosts.setText(profile.hosts());
            path.setText(profile.path());
            annotate.setSelected(profile.annotate());
            source.setSelectedItem(profile.source());
            locator.setSelectedItem(profile.locator());
            expression.setText(profile.expression());
            prefix.setText(profile.notePrefix());
            cookie.setText(profile.sessionCookie());
            ignoreCookie.setSelected(profile.ignoreSessionCookie());
            cookie.setEnabled(!profile.ignoreSessionCookie());
            logout.setRule(profile.logout());
        });
    }

    static final class AutoAnnotate {
        private final JCheckBox annotate;
        private final JTextField expression;
        private boolean loading;
        private boolean manual;

        AutoAnnotate(JCheckBox annotate, JTextField expression) {
            this.annotate = annotate;
            this.expression = expression;
            annotate.addActionListener(event -> {
                if (!loading) manual = true;
            });
            expression.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
                @Override public void insertUpdate(javax.swing.event.DocumentEvent event) { update(); }
                @Override public void removeUpdate(javax.swing.event.DocumentEvent event) { update(); }
                @Override public void changedUpdate(javax.swing.event.DocumentEvent event) { update(); }
            });
        }

        void load(CaptureProfile profile, Runnable populate) {
            loading = true;
            try {
                populate.run();
                manual = profile.hasLabelRule() || profile.annotate();
            } finally {
                loading = false;
            }
        }

        void saved(CaptureProfile profile) {
            manual = profile.hasLabelRule() || profile.annotate();
        }

        private void update() {
            if (!loading && !manual) {
                annotate.setSelected(!expression.getText().isBlank());
            }
        }
    }
}
