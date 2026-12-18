package trafficworkbench;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;

import javax.swing.*;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.util.function.Consumer;

final class ExchangeView {
    private static final int MAX_REQUEST_PREVIEW_BYTES = 2 * 1024 * 1024;
    private static final int MAX_RESPONSE_PREVIEW_BYTES = 6 * 1024 * 1024;
    private static final int MAX_HIGHLIGHT_BYTES = 1024 * 1024;

    private final MontoyaApi api;
    private final Consumer<String> feedback;
    private final HttpRequestEditor request;
    private final HttpResponseEditor response;
    private final CardLayout requestLayout = new CardLayout();
    private final CardLayout responseLayout = new CardLayout();
    private final JPanel requestCards = new JPanel(requestLayout);
    private final JPanel responseCards = new JPanel(responseLayout);
    private final JButton loadRequest = new JButton("Load full request");
    private final JButton loadResponse = new JButton("Load full response");
    private final JLabel requestStatus = new JLabel("Select a record.", SwingConstants.CENTER);
    private final JLabel responseStatus = new JLabel("Select a record.", SwingConstants.CENTER);
    private final JLabel targetLabel = new JLabel("Target: —");
    private final JButton sendToRepeater = new JButton("Send to Repeater");
    private final JButton sendToOrganizer = new JButton("Send to Organizer");
    private final JButton copyUrl = new JButton("Copy URL");
    private final JPanel container = new JPanel(new BorderLayout(0, 4));
    private HttpRequestResponse current;
    private int requestBytes;
    private int responseBytes;
    private String requestSearch = "";
    private String responseSearch = "";

    ExchangeView(MontoyaApi api) {
        this(api, null);
    }

    ExchangeView(MontoyaApi api, Consumer<String> feedback) {
        this.api = api;
        this.feedback = feedback;
        request = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        response = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        requestCards.add(request.uiComponent(), "editor");
        requestCards.add(statusCard(requestStatus, loadRequest), "status");
        responseCards.add(response.uiComponent(), "editor");
        responseCards.add(statusCard(responseStatus, loadResponse), "status");
        loadRequest.addActionListener(event -> {
            var req = requestWithService(current);
            if (req != null) {
                request.setRequest(req);
                requestLayout.show(requestCards, "editor");
            }
        });
        loadResponse.addActionListener(event -> {
            var exchange = current;
            if (exchange != null && exchange.response() != null) {
                response.setResponse(exchange.response());
                responseLayout.show(responseCards, "editor");
            }
        });
        requestLayout.show(requestCards, "status");
        responseLayout.show(responseCards, "status");
        requestCards.setBorder(BorderFactory.createTitledBorder("Request"));
        responseCards.setBorder(BorderFactory.createTitledBorder("Response"));

        targetLabel.putClientProperty("html.disable", Boolean.TRUE);
        sendToRepeater.setEnabled(false);
        sendToOrganizer.setEnabled(false);
        copyUrl.setEnabled(false);
        sendToRepeater.addActionListener(event -> sendCurrentToRepeater());
        sendToOrganizer.addActionListener(event -> sendCurrentToOrganizer());
        copyUrl.addActionListener(event -> copyCurrentUrl());

        var header = new JPanel(new BorderLayout(8, 0));
        header.setBorder(BorderFactory.createEmptyBorder(2, 2, 0, 2));
        header.add(targetLabel, BorderLayout.CENTER);
        var actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 5, 0));
        actions.add(sendToRepeater);
        actions.add(sendToOrganizer);
        actions.add(copyUrl);
        header.add(actions, BorderLayout.EAST);

        JSplitPane split = split(JSplitPane.HORIZONTAL_SPLIT, requestCards, responseCards, .5);
        container.add(header, BorderLayout.NORTH);
        container.add(split, BorderLayout.CENTER);
    }

    private static JPanel statusCard(JLabel status, JButton action) {
        var panel = new JPanel(new GridBagLayout());
        var position = new GridBagConstraints();
        position.gridx = 0;
        position.gridy = 0;
        position.insets = new Insets(4, 6, 4, 6);
        panel.add(status, position);
        position.gridy++;
        action.setVisible(false);
        panel.add(action, position);
        return panel;
    }

    static JSplitPane split(int orientation, Component first, Component second, double ratio) {
        var layout = new JSplitPane(orientation, first, second);
        layout.setResizeWeight(ratio);
        layout.addComponentListener(new java.awt.event.ComponentAdapter() {
            @Override public void componentResized(java.awt.event.ComponentEvent event) {
                if (layout.getWidth() <= 0 || layout.getHeight() <= 0) return;
                layout.removeComponentListener(this);
                layout.setDividerLocation(ratio);
            }
        });
        return layout;
    }

    JComponent component() { return container; }

    void show(HttpRequestResponse exchange) {
        show(exchange, "");
    }

    void show(HttpRequestResponse exchange, String search) {
        show(exchange, search, search);
    }

    void show(HttpRequestResponse exchange, String requestMatch, String responseMatch) {
        boolean messageChanged = current != exchange;
        if (messageChanged) {
            current = exchange;
            loadEditors(exchange);
        }
        String requestTerm = requestBytes > 0 && requestBytes <= MAX_HIGHLIGHT_BYTES ? requestMatch : "";
        String responseTerm = responseBytes > 0 && responseBytes <= MAX_HIGHLIGHT_BYTES ? responseMatch : "";
        if (requestBytes > 0 && requestBytes <= MAX_REQUEST_PREVIEW_BYTES
                && (!requestTerm.equals(requestSearch) || messageChanged && !requestTerm.isEmpty())) {
            requestSearch = requestTerm;
            request.setSearchExpression(requestTerm);
        }
        if (responseBytes > 0 && responseBytes <= MAX_RESPONSE_PREVIEW_BYTES
                && (!responseTerm.equals(responseSearch) || messageChanged && !responseTerm.isEmpty())) {
            responseSearch = responseTerm;
            response.setSearchExpression(responseTerm);
        }
    }

    private void loadEditors(HttpRequestResponse exchange) {
        var req = requestWithService(exchange);
        var res = exchange == null ? null : exchange.response();
        requestBytes = req == null ? 0 : req.toByteArray().length();
        responseBytes = res == null ? 0 : res.toByteArray().length();
        loadRequest.setVisible(req != null && requestBytes > MAX_REQUEST_PREVIEW_BYTES);
        loadResponse.setVisible(res != null && responseBytes > MAX_RESPONSE_PREVIEW_BYTES);

        HttpService service = req == null ? null : req.httpService();
        boolean hasTarget = req != null && service != null;
        targetLabel.setText(hasTarget ? "Target: " + formatService(service) : "Target: —");
        sendToRepeater.setEnabled(hasTarget);
        sendToOrganizer.setEnabled(hasTarget);
        copyUrl.setEnabled(hasTarget);

        if (req != null && requestBytes <= MAX_REQUEST_PREVIEW_BYTES) {
            request.setRequest(req);
            requestLayout.show(requestCards, "editor");
        } else {
            requestStatus.setText(req == null ? "Select a record." : "The request exceeds the preview limit.");
            requestLayout.show(requestCards, "status");
        }
        if (res != null && responseBytes <= MAX_RESPONSE_PREVIEW_BYTES) {
            response.setResponse(res);
            responseLayout.show(responseCards, "editor");
        } else {
            responseStatus.setText(exchange == null ? "Select a record."
                    : res == null ? "No response was recorded for this exchange." : "The response exceeds the preview limit.");
            responseLayout.show(responseCards, "status");
        }
    }

    private void sendCurrentToRepeater() {
        var req = requestWithService(current);
        if (req == null || req.httpService() == null) return;
        try {
            api.repeater().sendToRepeater(req);
            notifyFeedback("Sent to Repeater · " + formatService(req.httpService()));
        } catch (RuntimeException ex) {
            api.logging().logToError("Could not send request to Repeater.", ex);
            notifyFeedback("Could not send request to Repeater.");
        }
    }

    private void sendCurrentToOrganizer() {
        var exchange = exchangeWithService(current);
        if (exchange == null || exchange.request() == null || exchange.request().httpService() == null) return;
        try {
            api.organizer().sendToOrganizer(exchange);
            notifyFeedback("Sent to Organizer · " + formatService(exchange.request().httpService()));
        } catch (RuntimeException ex) {
            api.logging().logToError("Could not send exchange to Organizer.", ex);
            notifyFeedback("Could not send exchange to Organizer.");
        }
    }

    private void copyCurrentUrl() {
        var req = requestWithService(current);
        if (req == null || req.httpService() == null) return;
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(req.url()), null);
            notifyFeedback("URL copied to the clipboard.");
        } catch (IllegalStateException ex) {
            notifyFeedback("The clipboard is busy. Try again.");
        }
    }

    private void notifyFeedback(String message) {
        if (feedback != null) {
            feedback.accept(message);
        }
    }

    static String formatService(HttpService service) {
        if (service == null) return "—";
        String scheme = service.secure() ? "https" : "http";
        boolean defaultPort = service.secure() && service.port() == 443 || !service.secure() && service.port() == 80;
        return defaultPort ? scheme + "://" + service.host() : scheme + "://" + service.host() + ":" + service.port();
    }

    static HttpRequest requestWithService(HttpRequestResponse exchange) {
        if (exchange == null || exchange.request() == null) return null;
        HttpRequest req = exchange.request();
        if (req.httpService() != null) return req;
        HttpService service = exchange.httpService();
        if (service == null) {
            service = serviceFromHostHeader(req);
        }
        return service == null ? req : req.withService(service);
    }

    static HttpRequestResponse exchangeWithService(HttpRequestResponse exchange) {
        if (exchange == null || exchange.request() == null) return null;
        HttpRequest req = requestWithService(exchange);
        if (req == exchange.request()) return exchange;
        return HttpRequestResponse.httpRequestResponse(req, exchange.response());
    }

    private static HttpService serviceFromHostHeader(HttpRequest request) {
        String hostHeader = request.headerValue("Host");
        if (hostHeader == null || hostHeader.isBlank()) return null;
        String value = hostHeader.strip();
        String host = value;
        int port = 443;
        int colon = value.lastIndexOf(':');
        if (colon > 0 && value.indexOf(']') < colon) {
            try {
                port = Integer.parseInt(value.substring(colon + 1));
                host = value.substring(0, colon);
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return port >= 1 && port <= 65535 ? HttpService.httpService(host, port, port != 80) : null;
    }
}
