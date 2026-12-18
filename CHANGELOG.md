# Release notes

## 1.4.0

- Target **Burp Suite Professional 2025.5+** to align multi-source plain-text/regex search with Burp Professional's Cross-Tool Search edition tier.
- Remove the custom persistent traffic archive, `Archive` table tab, multi-tool capture store, TSV/Logger CSV import-export, and right-click archive collection actions so the workbench focuses on **session-aware user attribution**, **cookie tracing**, and **structured cross-exchange search** over Burp's native sources (**Proxy history**, **Target Site Map**, **Scanner findings**, and **Organizer**). Existing v1/v2 project profiles remain backward-compatible and legacy archive data is cleaned up automatically.
- Migrate project configuration from a custom modal dialog to Burp's native **Settings → Extensions → HTTP Traffic Workbench** panel (`SettingsPanel` via `api.userInterface().registerSettingsPanel()`).
- Make live Proxy labeling lock-free and non-blocking on Burp proxy threads: `handleRequestToBeSent` and `handleResponseToBeSent` perform O(1) lock-free lookups without reading message bodies, while body parsing, session transitions, and coalesced Proxy history note backfilling run asynchronously on dedicated background workers.
- Wrap all background `SwingWorker` and executor task boundaries in explicit `try/catch` blocks logging failures to `api.logging().logToError()`.
- Display the target `HttpService` (`https://host:port`) in search result previews and add **Send to Repeater**, **Send to Organizer**, and **Copy URL** actions (both in the preview bar and the results table right-click menu) with `HttpService` preserved intact.

## 1.3.1

- Fix false session drops during concurrent requests when responses refresh the same session cookie (`Set-Cookie` sliding expiry) or combine an expired/cleared cookie header with a single active replacement value.
- Add **Track active user without cookie (ignore Set-Cookie)** in **Label history** and **Project settings** to label covered traffic from login until logout, next login, or idle timeout without depending on `Cookie` or `Set-Cookie` values.
- Label live Proxy requests immediately as they are sent (`handleRequestToBeSent`) for active sessions and request-side logins instead of waiting for the response, and seed active live sessions from Proxy history when saving a rule or loading the extension.
- Add **HTTP Traffic Workbench · Use selected exchange as logout…** to the Burp context menu to pre-fill the logout route, method, and status directly from a selected logout exchange.
- Accept full URLs (`https://...`), paths with query strings, exact paths, or regexes in **Login URL or path** and **Logout URL or path** fields.

## 1.3.0

- Add a **Sessions** tab on the main extension view showing the saved login and logout rule, live labeling toggle, active tracked sessions (with raw cookie values hidden), and a bounded in-memory log of login, logout, rotation, expiration, and rejection events.
- Show an **Event** column in historical label previews alongside a **Login & logout events** tab and summary counts so matched and rejected login/logout rules are visible before applying notes.
- Enable automatic live Proxy labeling by default when defining a new rule in **Label history** or **Project settings**, while preserving an explicit manual pause on existing rules.
- Preserve existing manual Proxy notes, line endings, highlight colors, and existing user labels when writing live or historical user notes.
- Display saved exact login and logout paths in readable form in **Label history** and the **Sessions** summary, and reflect live labeling status in the main tab status bar.

## 1.2.0

- Add a searchable **Users** tab for labels observed in Proxy history and saved traffic. Select a label to browse its records or use **User filter** in search.
- Search for compatible JSON fields across requests and responses. Follow exact matches through other fields at up to three levels, the new default.
- Follow learned field names across JSON, HTML, static JavaScript, XML, and forms, including links between decimal integers and their text spellings.
- With **Partial value matches** enabled, find discovered values inside longer fields at token boundaries.
- Match quoted and unquoted decimal integer values in JSON. Continue checking related JSON fields when the discovery index fills.
- Leave **Target site map** off by default. Enable it in **Sources** when needed.
- Open responses up to 6 MiB automatically and load larger responses on demand.
- Read user labels alongside other lines in Proxy notes. The Users view shows labels and record counts and reads the current project locally.

## 1.1.0

- Highlight the originating user in the **User** column when searching from a labeled HTTP message. The highlight applies to matching user labels on the same host.
- Add **Hide source user** to the search results. It filters displayed and incoming matches during a search. Clear the checkbox to restore hidden rows without running the search again.

## 1.0.2

- Fix selection-based searches in formatted HTTP editors by reading the selected text directly and preserving line breaks in the search term.
- Show user labels from existing Proxy history notes that use the saved identifier field or header name. Prefer native Proxy annotations when the selected exchange is already in history.
- Keep existing labels when applying a preview. Report conflicting labels and failed writes, and allow retries without duplicating successful writes.
- Prevent failed or ambiguous logins from starting a tracked session. Respect cookie expiration and response timing when carrying labels across requests.

## 1.0.1

- Illustrate how a selected value leads to exact matches and comparable values in captured traffic.
- Cancel active archive transfers and project settings work when the extension unloads.
- Include background search, archive, and project settings failures in the Burp extension error log.

## 1.0.0

First public release of HTTP Traffic Workbench for Burp Suite 2025.5 and later.

- Search requests and responses across Proxy history, project data, captured tool traffic, and imported archives.
- Follow identifiers across JSON, XML, HTML, forms, headers, cookies, and other message formats.
- Trace session cookies and preview user labels before applying them to Proxy history.
- Try the extension offline with the included synthetic traffic archive.

Install `http-traffic-workbench.jar` as a Java extension from **Extensions → Installed → Add**. See the [user guide](docs/user-guide.md) for installation and usage.
