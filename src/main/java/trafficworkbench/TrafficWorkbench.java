package trafficworkbench;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyRequestHandler;
import burp.api.montoya.proxy.http.ProxyRequestReceivedAction;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public final class TrafficWorkbench implements BurpExtension, ProxyRequestHandler, ProxyResponseHandler {
    static final String NAME = "HTTP Traffic Workbench";
    private static final int LIVE_BODY_LIMIT = 256 * 1024;
    private static final int MAX_PENDING_BACKFILL = 256;
    private static final int BACKFILL_TAIL_LIMIT = 300;
    private static final int BACKFILL_MAX_ATTEMPTS = 3;
    private static final long BACKFILL_DEBOUNCE_MS = 100;

    private final AtomicBoolean closing = new AtomicBoolean();
    private final AtomicBoolean queueWarning = new AtomicBoolean();
    private final AtomicBoolean backfillScheduled = new AtomicBoolean();
    private final ConcurrentLinkedQueue<PendingNote> pendingBackfill = new ConcurrentLinkedQueue<>();
    private final AtomicInteger pendingBackfillCount = new AtomicInteger();

    private final ThreadPoolExecutor capture = new ThreadPoolExecutor(
            1, 1, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(512), runnable -> {
                var worker = new Thread(runnable, "http-traffic-workbench-sessions");
                worker.setDaemon(true);
                return worker;
            }, (task, executor) -> {
                if (!executor.isShutdown() && queueWarning.compareAndSet(false, true)) {
                    apiWarning();
                }
            });

    private final ExecutorService seeder = Executors.newSingleThreadExecutor(runnable -> {
        var worker = new Thread(runnable, "http-traffic-workbench-seeder");
        worker.setDaemon(true);
        return worker;
    });

    private final ScheduledExecutorService backfillScheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
        var worker = new Thread(runnable, "http-traffic-workbench-backfill");
        worker.setDaemon(true);
        return worker;
    });

    private MontoyaApi api;
    private Persistence persistence;
    private final SessionActivity activity = new SessionActivity();
    private volatile RuntimeProfile runtime;
    private volatile CollectorTab tab;
    private volatile WorkbenchSettingsPanel settingsPanel;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        persistence = new Persistence(api);
        CaptureProfile profile = persistence.loadProfile();
        runtime = new RuntimeProfile(profile.compile(), new UserLabeler());
        seedSessionsAsync(runtime);
        api.proxy().registerRequestHandler(this);
        api.proxy().registerResponseHandler(this);
        var menu = new SearchContextMenu(api, () -> runtime.profile.settings(), this::saveProfile);
        api.extension().registerUnloadingHandler(() -> {
            closing.set(true);
            menu.close();
            if (tab != null) tab.close();
            if (settingsPanel != null) settingsPanel.closeOnUnload();
            shutdownExecutor(seeder);
            shutdownExecutor(capture);
            shutdownExecutor(backfillScheduler);
        });
        api.userInterface().registerContextMenuItemsProvider(menu);
        SwingUtilities.invokeLater(() -> {
            if (closing.get()) return;
            var panel = new WorkbenchSettingsPanel(profile, this::saveProfile, api.logging());
            api.userInterface().applyThemeToComponent(panel.uiComponent());
            api.userInterface().registerSettingsPanel(panel);
            settingsPanel = panel;
            tab = new CollectorTab(api, menu, () -> runtime.profile.settings(), this::saveProfile,
                    activity, this::activeSessions);
            api.userInterface().registerSuiteTab(NAME, tab.uiComponent());
        });
        api.logging().logToOutput(NAME + " " + BuildInfo.release() + " loaded.");
        api.logging().logToOutput("GitHub repository · " + BuildInfo.REPOSITORY_URL);
        api.logging().logToOutput("GitHub profile · " + BuildInfo.OWNER_URL);
    }

    private static void shutdownExecutor(ExecutorService executor) {
        executor.shutdown();
        try {
            if (!executor.awaitTermination(2, TimeUnit.SECONDS)) executor.shutdownNow();
        } catch (InterruptedException ex) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    private void apiWarning() {
        api.logging().logToError(NAME + " · Session labeling queue is full. Some live updates were skipped.");
    }

    private void saveProfile(CaptureProfile profile) throws IOException {
        var compiled = profile.compile();
        if (closing.get()) throw new IOException("The extension is closing.");
        persistence.saveProfile(profile);
        var current = runtime;
        if (!current.profile.settings().equals(profile)) {
            var next = new RuntimeProfile(compiled, new UserLabeler());
            runtime = next;
            seedSessionsAsync(next);
        }
        activity.notifyChanged();
        var view = tab;
        if (view != null) {
            SwingUtilities.invokeLater(view::profileUpdated);
        }
        var panel = settingsPanel;
        if (panel != null) {
            panel.syncProfile(profile);
        }
    }

    private void seedSessionsAsync(RuntimeProfile target) {
        var settings = target.profile.settings();
        if (!settings.tracksSessions() || !settings.annotate() || api == null || api.proxy() == null) {
            return;
        }
        seeder.execute(() -> {
            if (closing.get() || runtime != target) return;
            try {
                var seeded = HistoryLabeler.seed(api.proxy().history(), target.profile,
                        () -> closing.get() || runtime != target);
                if (!closing.get() && runtime == target && seeded.hasSession()) {
                    capture.execute(() -> {
                        try {
                            if (!closing.get() && runtime == target) {
                                target.labeler.mergeSeeded(seeded);
                                activity.notifyChanged();
                            }
                        } catch (Exception ex) {
                            reportProxyError("Could not merge seeded Proxy sessions.", ex);
                        }
                    });
                }
            } catch (Exception ex) {
                reportProxyError("Could not seed sessions from Proxy history.", ex);
            }
        });
    }

    private List<SessionActivity.ActiveSession> activeSessions() {
        var current = runtime;
        var settings = current.profile.settings();
        if (!settings.tracksSessions()) return List.of();
        String cookieLabel = settings.ignoreSessionCookie() ? "(ignored)" : settings.sessionCookie();
        return current.labeler.activeSessions(cookieLabel, System.currentTimeMillis(),
                settings.sessionMinutes() * 60_000L);
    }

    @Override
    public ProxyRequestReceivedAction handleRequestReceived(InterceptedRequest request) {
        return ProxyRequestReceivedAction.continueWith(request);
    }

    @Override
    public ProxyRequestToBeSentAction handleRequestToBeSent(InterceptedRequest request) {
        var current = runtime;
        var profile = current.profile;
        var settings = profile.settings();
        try {
            if (!settings.annotate() || !profile.covers(request)) {
                return ProxyRequestToBeSentAction.continueWith(request);
            }
            long now = System.currentTimeMillis();
            if (settings.tracksSessions()) {
                current.requests.sent(request.messageId(), now);
            }
            if (settings.tracksSessions() && profile.includesPath(request)) {
                String label = current.labeler.fastLabelForRequest(profile, request, now);
                if (UserLabeler.shouldAddNote(request.annotations(), settings, label)) {
                    return ProxyRequestToBeSentAction.continueWith(request,
                            UserLabeler.addNote(request.annotations(), settings, label));
                }
            }
        } catch (Exception ex) {
            reportProxyError("Could not process an outgoing Proxy request.", ex);
        }
        return ProxyRequestToBeSentAction.continueWith(request);
    }

    @Override
    public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse response) {
        return ProxyResponseReceivedAction.continueWith(response);
    }

    @Override
    public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse response) {
        RuntimeProfile current = runtime;
        var profile = current.profile;
        var request = response.initiatingRequest();
        try {
            var settings = profile.settings();
            long received = System.currentTimeMillis();
            Long sent = !settings.tracksSessions() ? null : current.requests.completed(response.messageId());
            if (!settings.annotate() || !profile.covers(request)) {
                return ProxyResponseToBeSentAction.continueWith(response);
            }
            boolean included = profile.includesPath(request);
            if (!included && !settings.tracksSessions()) {
                return ProxyResponseToBeSentAction.continueWith(response);
            }
            var annotations = response.annotations();
            boolean alreadyAnnotated = annotations != null
                    && !UserLabeler.readNote(annotations.notes(), settings).isEmpty();
            if (!alreadyAnnotated && included && settings.tracksSessions()) {
                String fastLabel = current.labeler.fastLabelForRequest(profile, request, sent == null ? received : sent);
                if (UserLabeler.shouldAddNote(annotations, settings, fastLabel)) {
                    enqueue(current, response, included, true, sent, received);
                    return ProxyResponseToBeSentAction.continueWith(response,
                            UserLabeler.addNote(annotations, settings, fastLabel));
                }
            }
            enqueue(current, response, included, alreadyAnnotated, sent, received);
        } catch (Exception ex) {
            reportProxyError("Could not process a Proxy response.", ex);
        }
        return ProxyResponseToBeSentAction.continueWith(response);
    }

    private void enqueue(RuntimeProfile current, InterceptedResponse response, boolean included,
                         boolean alreadyAnnotated, Long sent, long received) {
        if (closing.get()) return;
        capture.execute(() -> {
            if (closing.get() || runtime != current) return;
            try {
                var request = response.initiatingRequest();
                long time = sent == null ? Long.MIN_VALUE : sent;
                String label = current.labeler.evaluate(current.profile, request, response, LIVE_BODY_LIMIT,
                        time, Math.max(time, received), true, activity).label();
                if (included && !alreadyAnnotated && !label.isEmpty()) {
                    scheduleBackfill(PendingNote.from(current.profile.settings(), request, response, label));
                }
            } catch (Exception ex) {
                reportProxyError("Could not evaluate session label for Proxy exchange.", ex);
            }
        });
    }

    private void scheduleBackfill(PendingNote note) {
        if (note == null || closing.get()) return;
        if (pendingBackfillCount.incrementAndGet() > MAX_PENDING_BACKFILL) {
            if (pendingBackfill.poll() != null) {
                pendingBackfillCount.decrementAndGet();
            }
        }
        pendingBackfill.add(note);
        triggerBackfillDrain();
    }

    private void triggerBackfillDrain() {
        if (closing.get() || !backfillScheduled.compareAndSet(false, true)) return;
        try {
            backfillScheduler.schedule(this::drainBackfill, BACKFILL_DEBOUNCE_MS, TimeUnit.MILLISECONDS);
        } catch (RuntimeException ex) {
            backfillScheduled.set(false);
            if (!closing.get()) {
                reportProxyError("Could not schedule Proxy history note backfill.", ex);
            }
        }
    }

    private void drainBackfill() {
        backfillScheduled.set(false);
        if (closing.get()) return;
        try {
            var batch = new ArrayList<PendingNote>();
            PendingNote item;
            while ((item = pendingBackfill.poll()) != null) {
                pendingBackfillCount.decrementAndGet();
                batch.add(item);
            }
            if (batch.isEmpty() || api == null || api.proxy() == null) return;
            List<ProxyHttpRequestResponse> history = api.proxy().history();
            int start = Math.max(0, history.size() - BACKFILL_TAIL_LIMIT);
            var remaining = new ArrayList<PendingNote>();
            for (PendingNote pending : batch) {
                if (closing.get()) return;
                if (!stampMatchingHistoryEntry(history, start, pending) && pending.attempts() + 1 < BACKFILL_MAX_ATTEMPTS) {
                    remaining.add(pending.nextAttempt());
                }
            }
            if (!remaining.isEmpty() && !closing.get()) {
                for (PendingNote retry : remaining) {
                    if (pendingBackfillCount.incrementAndGet() <= MAX_PENDING_BACKFILL) {
                        pendingBackfill.add(retry);
                    } else {
                        pendingBackfillCount.decrementAndGet();
                    }
                }
                triggerBackfillDrain();
            }
        } catch (Exception ex) {
            reportProxyError("Could not backfill Proxy history notes.", ex);
        }
    }

    private static boolean stampMatchingHistoryEntry(List<ProxyHttpRequestResponse> history, int start, PendingNote pending) {
        for (int i = history.size() - 1; i >= start; i--) {
            ProxyHttpRequestResponse item = history.get(i);
            var annotations = item.annotations();
            if (!UserLabeler.shouldAddNote(annotations, pending.profile(), pending.label())) {
                continue;
            }
            var req = ProxyMessages.request(item);
            var res = ProxyMessages.response(item);
            if (req == null || res == null) continue;
            var service = req.httpService() != null ? req.httpService() : item.httpService();
            if (service == null) continue;
            if (service.port() != pending.port()
                    || service.secure() != pending.secure()
                    || res.statusCode() != pending.status()
                    || !service.host().equalsIgnoreCase(pending.host())
                    || !req.method().equals(pending.method())
                    || !req.pathWithoutQuery().equals(pending.path())) {
                continue;
            }
            long hash = Util.contentHash(HttpRequestResponse.httpRequestResponse(req, res));
            if (hash != pending.contentHash()) continue;
            String currentNotes = annotations == null ? null : annotations.notes();
            String updated = UserLabeler.noteText(currentNotes, pending.profile().notePrefix(), pending.label());
            if (annotations != null && !updated.equals(currentNotes)) {
                annotations.setNotes(updated);
            }
            return true;
        }
        return false;
    }

    private void reportProxyError(String message, Throwable error) {
        api.logging().logToError(NAME + " · " + message, error);
    }

    private record RuntimeProfile(CaptureProfile.Compiled profile, UserLabeler labeler, RequestTimes requests) {
        RuntimeProfile(CaptureProfile.Compiled profile, UserLabeler labeler) {
            this(profile, labeler, new RequestTimes());
        }
    }

    private record PendingNote(CaptureProfile profile, String host, int port, boolean secure, String method,
                               String path, short status, long contentHash, String label, int attempts) {
        static PendingNote from(CaptureProfile profile, burp.api.montoya.http.message.requests.HttpRequest request,
                                InterceptedResponse response, String label) {
            var service = request == null ? null : request.httpService();
            if (service == null || response == null) return null;
            long hash = Util.contentHash(HttpRequestResponse.httpRequestResponse(request, response));
            return new PendingNote(profile, service.host().toLowerCase(Locale.ROOT), service.port(), service.secure(),
                    request.method(), request.pathWithoutQuery(), response.statusCode(), hash, label, 0);
        }

        PendingNote nextAttempt() {
            return new PendingNote(profile, host, port, secure, method, path, status, contentHash, label, attempts + 1);
        }
    }

    static final class RequestTimes {
        private static final int LIMIT = 4_096;
        private final ConcurrentHashMap<Integer, Long> sent = new ConcurrentHashMap<>();
        private final ConcurrentLinkedQueue<Integer> order = new ConcurrentLinkedQueue<>();
        private final AtomicInteger count = new AtomicInteger();

        void sent(int id, long time) {
            if (sent.put(id, time) == null) {
                order.add(id);
                if (count.incrementAndGet() > LIMIT) {
                    evictOldest();
                }
            }
        }

        Long completed(int id) {
            Long value = sent.remove(id);
            if (value != null) {
                count.decrementAndGet();
            }
            return value;
        }

        private void evictOldest() {
            while (count.get() > LIMIT) {
                Integer oldest = order.poll();
                if (oldest == null) break;
                if (sent.remove(oldest) != null) {
                    count.decrementAndGet();
                }
            }
        }
    }
}
