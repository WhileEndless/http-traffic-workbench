# HTTP Traffic Workbench

**v1.4.0** · [GitHub releases](https://github.com/WhileEndless/http-traffic-workbench/releases) · [WhileEndless](https://github.com/WhileEndless)

**Burp Suite Professional 2025.5+** extension for **session-aware user attribution**, **cookie tracing**, and **structured cross-exchange search**.

**What value did this field have for another user?** Select a value in a Burp request or response and choose **HTTP Traffic Workbench · Search traffic for selection…**. HTTP Traffic Workbench finds where that value appeared across Burp's native sources and surfaces comparable values already observed in other exchanges.

## Follow a value through captured traffic

Suppose a login request contains `username=demo-user-42`. Select `demo-user-42` and search in **Auto** mode. **Direct matches** show the same value under `userId` in a JSON response and under `accountRef` in other traffic. Open **Related fields** to see a comparable value, `demo-user-84`, observed under `accountRef` in a different exchange.

```mermaid
flowchart TD
    A["Select demo-user-42 in the login request"] --> B["Search traffic for selection · Auto"]
    B --> C["Direct matches<br/>userId: demo-user-42<br/>accountRef: demo-user-42"]
    B --> D["Related fields<br/>accountRef: demo-user-84"]
```

Select any result to inspect the original request and response, view its target `HttpService`, or send it directly to **Repeater** or **Organizer**. The search runs locally over Burp's native sources and generates no HTTP requests.

## What it does

- **Structured multi-mode search.** Search field names, values, or plain text/regex across query parameters, headers, cookies, forms, JSON, XML, HTML, and JavaScript. **Auto** uses the selected message for context and ranks exact matches above comparable values.
- **Native Burp sources — zero duplicate traffic storage.** Searches **Proxy history**, **Target Site Map**, **Scanner findings**, and **Organizer** directly without storing a separate copy of HTTP traffic. Use Burp's native **Send to Organizer** to collect interesting requests from Repeater, Intruder, or Logger for later searching.
- **Track users by session.** Right-click a login or logout exchange in **Proxy → HTTP history** and choose **Use selected exchange as login…** or **Use selected exchange as logout…**. Choose where to read the user identifier and pick a session cookie—or enable **Track active user without cookie (ignore Set-Cookie)** to follow the active user until logout or the next login. Live Proxy labeling uses lock-free lookups on proxy threads and evaluates bodies asynchronously in the background. Review active rules, tracked sessions, and local rule activity in the **Sessions** tab. Existing Proxy notes and highlight colors are preserved.
- **Browse labeled users.** Open **Users** to search labels found in Proxy notes. Select a user to browse their traffic, or use **User filter** inside Search.
- **Native Burp Settings integration.** Configure scope, identifier extraction, session matching, and logout rules in **Burp Settings → Extensions → HTTP Traffic Workbench**.

## Install

1. Download `http-traffic-workbench.jar` from [GitHub Releases](https://github.com/WhileEndless/http-traffic-workbench/releases), or build the JAR from this checkout.
2. In **Burp Suite Professional 2025.5 or later**, open **Extensions → Installed → Add**.
3. Choose **Java**, select the JAR, and click **Next** to load it. Open the **HTTP Traffic Workbench** tab.

To verify the download, compare its SHA-256 digest with `http-traffic-workbench.jar.sha256` from the same release.

## Build from source

Use JDK 17 or later and Maven. The build runs the tests and writes the extension to `target/http-traffic-workbench.jar`.

```sh
mvn clean package
```

## Quick start

1. Browse an application through Burp Proxy so **Proxy → HTTP history** contains traffic (including a login exchange if you want user attribution).
2. Select a field name or value in any Burp message editor (Proxy, Repeater, Organizer, etc.) and choose **HTTP Traffic Workbench · Search traffic for selection…** from the context menu.
3. Inspect **Direct matches** and **Related fields**, then use **Send to Repeater** or **Send to Organizer** from the preview bar or results right-click menu.
4. For user labels, right-click a login or logout exchange in **Proxy → HTTP history** and choose **HTTP Traffic Workbench · Use selected exchange as login…** or **Use selected exchange as logout…**.

## Documentation

- [User guide](docs/user-guide.md) covers search modes and scoring, Burp sources, supported formats, cookie tracing, user labeling, Burp Settings integration, and performance limits.
- [Release notes](CHANGELOG.md)
