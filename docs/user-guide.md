# HTTP Traffic Workbench user guide

[Overview and quick start](../README.md)

A **Burp Suite Professional 2025.5+** extension for **session-aware user attribution**, **cookie tracing**, and **structured cross-exchange search**. It reads directly from Burp's native sources (Proxy history, Target Site Map, Scanner findings, and Organizer) without duplicating HTTP traffic into a separate archive.

## Install

1. Download `http-traffic-workbench.jar` from [GitHub Releases](https://github.com/WhileEndless/http-traffic-workbench/releases).
2. In **Burp Suite Professional 2025.5 or later**, open **Extensions → Installed → Add**, select **Java**, choose the JAR, and click **Next**.
3. Open the **HTTP Traffic Workbench** tab (**Sessions** and **Users**) and configure project rules under **Settings → Extensions → HTTP Traffic Workbench**. **Info** shows the release and GitHub links, and Burp’s extension output logs them at startup.

Build from source with JDK 17 or later and Maven. Run `mvn clean package` to run the tests and build `target/http-traffic-workbench.jar`. The JAR bundles its JSON parser and loads the Montoya API from Burp.

[PortSwigger · Loading an extension in Burp](https://portswigger.net/burp/documentation/desktop/extend-burp/extensions/creating/loading-in-burp)

### Troubleshooting

- If the extension fails to load, select it under **Extensions → Installed** and check its **Errors** tab. Confirm that you are running **Burp Suite Professional 2025.5 or later** and that the selected file is `http-traffic-workbench.jar`.
- If a search returns no results, check the selected **Sources**, clear **Same host** if you want cross-host matches, and reset any active **Advanced** filters.

## Search traffic

1. Click **Search traffic…** on the **HTTP Traffic Workbench** tab, or select text in any Burp HTTP editor, right-click, and choose **HTTP Traffic Workbench · Search traffic for selection…**.
2. Enter a term and press **Enter** or click **Search**. Use **Browse traffic** to list records with an empty query. **Auto** searches field names, values, and plain text, using the selected message for field context when available.
3. Direct matches and comparable values from related fields appear as the scan runs. Selecting a row opens the exchange, displays its target `HttpService` (`https://host:port`), and highlights the matching side. Use **Send to Repeater**, **Send to Organizer**, or **Copy URL** from the preview bar or the results table right-click menu.

Select **User filter**, type part of a label, select a user, and click **Apply**. The filter searches traffic with that exact label within the selected sources and other filters. Select **All users** to clear it.

**Depth** defaults to **3**. In **Auto**, selecting a key in a structured message searches for the key both as a field name and as a literal value. Its paired value can then lead to other fields, even when the source message is outside the selected traffic sources. Selecting the value does the reverse.

When a search starts from an HTTP message with a known user label, results for the same user and host display the label in an accent color in the **User** column. Use **Hide source user** beside **Results** to hide those rows and focus on other users' traffic.

**Mode** can focus the scan on **Field name**, **Field value**, or **Text**. HTTP header names are case-insensitive. Body field names, cookie names, and exact structured values are case-sensitive. Text search is case-insensitive by default and supports **Regex** and **Exclude matches** under **Advanced**. Enable **Collapse repeated matches** to keep one example per user, endpoint, tool, and message side.

### Traffic sources

Use **Sources** to switch individual Burp sources on or off. **Target site map** starts off and can be enabled from this menu.

**Same host** is checked by default in the main search controls. It uses the hostname of the HTTP message that opened the search and includes that host across paths, ports, and protocols. Clear **Same host** to search across hosts.

When you open the search from an HTTP message's context menu (including from Repeater, Intruder, or Logger), the selected exchange is included as context automatically.

| Source | Availability |
| --- | --- |
| **Proxy history** | Existing browser and client traffic in Proxy HTTP history, including records without responses. |
| **Target site map** | Request and response samples retained in the current Site map. |
| **Scanner findings** | HTTP evidence attached to issues in the Site map. |
| **Organizer** | Existing items in Burp Organizer (use Burp's native **Send to Organizer** to collect interesting messages from Repeater, Intruder, or Logger for later searching). |

### Supported formats

- **JSON** includes nested objects, arrays, and JSON encoded inside strings.
- **XML and SOAP** support local element names, attributes, and leaf text with DTD and external entity resolution disabled.
- **Forms and queries** include URL-encoded parameters, multipart text fields, nested multipart parts, and structured values embedded in forms.
- **HTML** includes input and output controls, textareas, select options, meta fields, `data-*` attributes, and embedded JSON fragments.
- **JavaScript** includes static literals in script responses, inline scripts, and event attributes.
- **Plain text** includes HTTP headers, request paths, queries, and decoded bodies (gzip, deflate, and declared charsets).

## Browse labeled users

Open **Users** on the **HTTP Traffic Workbench** tab. The directory reads user labels from Proxy history notes and shows each label with its record count. Type in **Find user** to narrow the list, then select a row and click **Browse user traffic** to open a filtered search.

## Trace a cookie

Right-click an HTTP exchange and select **HTTP Traffic Workbench · Trace a cookie…**. Choose an observed cookie from the request or response, or open **Trace a cookie…** from the main tab and enter a name and value manually. The cookie value column displays `Hidden` in the table and copied rows.

- **Exact trace** searches the case-sensitive cookie name and exact wire value in request `Cookie` and response `Set-Cookie` headers across the selected sources.
- **Follow observed replacements** uses chronological Proxy history for the selected service, following unambiguous single-value cookie rotations until removal or expiry.

## Label Proxy history & live sessions

1. Right-click a login exchange in **Proxy → HTTP history** and choose **HTTP Traffic Workbench · Use selected exchange as login…** (or **Use selected exchange as logout…** on a logout exchange).
2. Choose **User identifier source**, **User identifier field**, and **Session cookie name**—or enable **Track active user without cookie (ignore Set-Cookie)**.
3. Select **Preview** to inspect **Proposed notes** and **Login & logout events**, then **Apply notes** to write notes while preserving existing notes and highlight colors.
4. Select **Save rule to project** to persist the rule. Open the **Sessions** tab on the **HTTP Traffic Workbench** suite tab to review the active rule, toggle live Proxy labeling, inspect active tracked sessions (with cookie values hidden), and monitor local in-memory login/logout events.

When login and logout share a route, configure **Login request body regex**, **Logout request body regex**, and **Logout response body regex** under **Settings → Extensions → HTTP Traffic Workbench**.

## Configure and transfer a project

Open **Settings → Extensions → HTTP Traffic Workbench** in Burp's native Settings window:

- **Scope and filtering** controls Burp target scope, hostnames, and request path regex.
- **User identifier** controls live Proxy notes, request/response priority, field/header/regex extraction, note prefix, and optional extraction path/method/body conditions. Use **Test with body…** to test extraction against a sample body.
- **Session matching** controls the session cookie (or cookie-independent tracking) and idle timeout (default 30 minutes).
- **Logout** configures logout path, method, status, and optional body conditions.
- **Save to project** stores the profile in the open Burp project (`PersistedObject`). **Import profile…** and **Export profile…** transfer profile rules across projects.

## Performance and limits

- **Lock-free live Proxy path:** Active session lookups on Proxy threads use lock-free concurrent maps without reading message bodies. Login/logout body parsing (up to **256 KiB**) and session state transitions run asynchronously on a bounded background worker, and login-exchange notes are backfilled into Proxy history in coalesced batches.
- **Search limits:** Reads up to **4 MiB** of decoded body per message, paginates **200** rows per page up to **50,000** matches, and previews requests up to **2 MiB** and responses up to **6 MiB** automatically (larger messages load on demand).
- **Session memory limits:** Tracks up to **2,000** active sessions and retains up to **300** recent login/logout activity events strictly in memory without raw cookie values, query strings, or message bodies.

## Verify

Run `mvn clean package` to execute the automated test suite and build `target/http-traffic-workbench.jar`.
