package trafficworkbench;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.persistence.PersistedObject;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

final class Persistence {
    private static final String PROFILE_KEY = "capture.profile.v1";
    private static final String LEGACY_ARCHIVE_KEY = "capture.archive.v1";
    private static final long MAX_PROFILE_FILE = 64 * 1024;

    private final MontoyaApi api;
    private final PersistedObject project;

    Persistence(MontoyaApi api) {
        this.api = api;
        project = api.persistence().extensionData();
    }

    synchronized CaptureProfile loadProfile() {
        try {
            cleanupLegacyArchive();
            return CaptureProfile.decode(project.getString(PROFILE_KEY));
        } catch (IOException | RuntimeException ex) {
            api.logging().logToError("Could not load the project profile. Using default settings.", ex);
            return CaptureProfile.defaults();
        }
    }

    synchronized void saveProfile(CaptureProfile profile) throws IOException {
        try {
            project.setString(PROFILE_KEY, profile.encode());
            cleanupLegacyArchive();
        } catch (RuntimeException ex) {
            throw new IOException("Could not save the Burp project settings.", ex);
        }
    }

    private void cleanupLegacyArchive() {
        try {
            if (project.getByteArray(LEGACY_ARCHIVE_KEY) != null) {
                project.deleteByteArray(LEGACY_ARCHIVE_KEY);
            }
        } catch (RuntimeException ex) {
            api.logging().logToError("Could not remove legacy archive data from the Burp project.", ex);
        }
    }

    static void exportProfile(Path path, CaptureProfile profile) throws IOException {
        write(path, profile.encode());
    }

    static CaptureProfile importProfile(Path path) throws IOException {
        return CaptureProfile.decode(read(path, MAX_PROFILE_FILE));
    }

    private static void write(Path path, String value) throws IOException {
        Path target = path.toAbsolutePath();
        Path temp = Files.createTempFile(target.getParent(), ".http-traffic-workbench-", ".tmp");
        try {
            Files.writeString(temp, value, StandardCharsets.UTF_8);
            checkInterrupted();
            try {
                Files.move(temp, target, java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            } catch (java.nio.file.AtomicMoveNotSupportedException ignored) {
                Files.move(temp, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    private static String read(Path path, long maxBytes) throws IOException {
        checkInterrupted();
        if (Files.size(path) > maxBytes) {
            throw new IOException("The file exceeds the size limit.");
        }
        String text = Files.readString(path, StandardCharsets.UTF_8);
        checkInterrupted();
        return text;
    }

    static void checkInterrupted() throws InterruptedIOException {
        if (Thread.currentThread().isInterrupted()) throw new InterruptedIOException("File operation cancelled.");
    }
}
