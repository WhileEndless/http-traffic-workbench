package trafficworkbench;

import burp.api.montoya.core.ToolType;

import java.util.Locale;

enum TrafficSource {
    PROXY("Proxy history"),
    SITE_MAP("Target site map"),
    FINDINGS("Scanner findings"),
    ORGANIZER("Organizer");

    final String label;

    TrafficSource(String label) {
        this.label = label;
    }

    static TrafficSource forTool(ToolType tool) {
        return fromToolName(tool == null ? "" : tool.name());
    }

    static TrafficSource fromToolName(String tool) {
        return switch (tool.strip().toUpperCase(Locale.ROOT).replace(' ', '_').replace('-', '_')) {
            case "PROXY" -> PROXY;
            case "TARGET" -> SITE_MAP;
            case "SCANNER" -> FINDINGS;
            case "ORGANIZER" -> ORGANIZER;
            default -> null;
        };
    }

    static String label(TrafficSource source) {
        return source == null ? "Selected" : source.label;
    }

    @Override public String toString() {
        return label;
    }
}
