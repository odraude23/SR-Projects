import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*; import java.nio.file.attribute.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.stream.Collectors;
import javax.crypto.*;
import javax.crypto.spec.*;

/** Secure File Processing System - Encrypted file storage with session-based authentication and RBAC */
public class SecureFileProcessor {
    private static final String ENCRYPTION_ALG = "AES/GCM/NoPadding";
    private static final String KEY_ALG = "AES";
    private static final String SECURE_DIR = System.getProperty("user.home") + "/.secureapp/files/";
    private static final String BACKUP_DIR = System.getProperty("user.home") + "/.secureapp/backups/";
    private static final String SESSION_DIR = System.getProperty("user.home") + "/.secureapp/sessions/";
    private static final int KEY_SIZE = 256;
    private static final int SESSION_TIMEOUT = 86400000;
    private static final int GCM_TAG_LENGTH = 128;
    private static final int GCM_IV_LENGTH = 12;
    private static final long MAX_FILE_SIZE = 100 * 1024 * 1024; // 100MB
    private static final Set<String> RESERVED_NAMES = Set.of("CON", "PRN", "AUX", "NUL", "COM1", "COM2",
        "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
        "LPT6", "LPT7", "LPT8", "LPT9");

    private final Map<String, UserSession> activeSessions = new ConcurrentHashMap<>();
    private final SecureRandom secureRandom = new SecureRandom();
    private final ScheduledExecutorService cleanupExecutor = Executors.newSingleThreadScheduledExecutor();

    static class UserSession implements Serializable {
        private static final long serialVersionUID = 1L;
        final String username;
        final Set<String> permissions;
        final long createdAt;
        UserSession(String username, Set<String> permissions) {
            this.username = username;
            this.permissions = new HashSet<>(permissions);
            this.createdAt = System.currentTimeMillis();
        }
        boolean hasPermission(String permission) {
            if (permission == null) return false;
            return permissions.stream().filter(Objects::nonNull).anyMatch(p -> p.equals(permission));
        }
    }

    static class SecureFile {
        private final Path filePath;
        private final String owner;
        private final byte[] encryptedContent;
        private final byte[] signature;
        SecureFile(Path filePath, String owner, byte[] encryptedContent, byte[] signature) {
            if (filePath == null || owner == null || encryptedContent == null || signature == null) throw new IllegalArgumentException("Parameters cannot be null");
            this.filePath = filePath; this.owner = owner;
            this.encryptedContent = encryptedContent.clone(); this.signature = signature.clone();
        }
        Path getFilePath() { return filePath; }
        String getOwner() { return owner; }
        byte[] getEncryptedContent() { return encryptedContent.clone(); }
        byte[] getSignature() { return signature.clone(); }
    }

    public SecureFileProcessor() throws IOException {
        for (String dir : List.of(SECURE_DIR, BACKUP_DIR, SESSION_DIR)) {
            Files.createDirectories(Paths.get(dir));
            try {
                Files.setPosixFilePermissions(Paths.get(dir), PosixFilePermissions.fromString("rwx------"));
            } catch (UnsupportedOperationException e) {
                System.err.println("Warning: Cannot set POSIX permissions on " + dir);
            }
        }
        cleanupExecutor.scheduleAtFixedRate(this::cleanupExpiredSessions, 1, 1, TimeUnit.HOURS);
    }

    public String authenticateUser(String username, String password) throws Exception {
        if (!isValidUsername(username) || !isValidPassword(password)) throw new SecurityException("Authentication failed");
        // TODO: Verify password against secure credential store
        String sessionId = generateSessionId();
        activeSessions.put(sessionId, new UserSession(username, Set.of("READ", "WRITE", "DELETE"))); // TODO: Retrieve from database
        return sessionId;
    }

    private boolean isValidUsername(String username) {
        return username != null && !username.isEmpty() && username.length() <= 50 && username.matches("^[a-zA-Z0-9_]+$");
    }

    private boolean isValidPassword(String password) {
        if (password == null || password.length() < 12) return false;
        return password.chars().anyMatch(Character::isUpperCase) && password.chars().anyMatch(Character::isLowerCase) &&
            password.chars().anyMatch(Character::isDigit) && password.chars().anyMatch(ch -> !Character.isLetterOrDigit(ch));
    }

    public boolean validateToken(String token, String expectedToken) {
        if (token == null || expectedToken == null) return false;
        try {
            byte[] tokenHash = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
            byte[] expectedHash = MessageDigest.getInstance("SHA-256").digest(expectedToken.getBytes(StandardCharsets.UTF_8));
            return MessageDigest.isEqual(tokenHash, expectedHash);
        } catch (NoSuchAlgorithmException e) {
            return false;
        }
    }

    public SecureFile processFile(String sessionId, Path inputFile, String password) throws Exception {
        UserSession session = getValidSession(sessionId);
        if (!session.hasPermission("WRITE")) throw new SecurityException("Access denied");
        validateInputPath(inputFile);
        if (!Files.exists(inputFile)) throw new SecurityException("Access denied");
        if (!Files.isReadable(inputFile)) throw new SecurityException("Access denied");
        if (Files.size(inputFile) > MAX_FILE_SIZE || Files.isSymbolicLink(inputFile)) throw new SecurityException("Access denied");
        SecretKey key = generateKey(password, session.username);
        byte[] encryptedContent = encryptData(Files.readAllBytes(inputFile), key); byte[] signature = generateSignature(encryptedContent, key);
        Path securePath = Paths.get(SECURE_DIR).resolve(session.username + "_" + generateRandomId() + "_" + sanitizeFilename(inputFile.getFileName().toString()));
        if (!securePath.normalize().toAbsolutePath().startsWith(Paths.get(SECURE_DIR).toAbsolutePath())) throw new SecurityException("Access denied");
        byte[] combined = new byte[32 + encryptedContent.length];
        System.arraycopy(signature, 0, combined, 0, 32); System.arraycopy(encryptedContent, 0, combined, 32, encryptedContent.length);
        Files.write(securePath, combined);
        return new SecureFile(securePath, session.username, encryptedContent, signature);
    }

    private void validateInputPath(Path path) throws SecurityException {
        if (path == null || path.normalize().toString().contains("..") || path.toString().contains("\0")) throw new SecurityException("Access denied");
        try { if (Files.isSymbolicLink(path)) throw new SecurityException("Access denied"); } catch (Exception e) { throw new SecurityException("Access denied"); }
    }

    private String generateRandomId() {
        byte[] randomBytes = new byte[16];
        secureRandom.nextBytes(randomBytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
    }

    private String sanitizeFilename(String filename) {
        if (filename == null || filename.isEmpty()) return "file";
        String sanitized = filename.replaceAll("^\\.+", "").replaceAll("[^a-zA-Z0-9_-]", "_").replaceAll("_{2,}", "_").replaceAll("\\.$", "").trim();
        if (RESERVED_NAMES.contains(sanitized.split("\\.")[0].toUpperCase())) sanitized = "file_" + sanitized;
        return sanitized.substring(0, Math.min(sanitized.length(), 50));
    }

    public byte[] retrieveFile(String sessionId, Path secureFilePath, String password) throws Exception {
        UserSession session = getValidSession(sessionId);
        if (!session.hasPermission("READ")) throw new SecurityException("Access denied");
        Path normalizedPath = secureFilePath.normalize().toAbsolutePath();
        if (!normalizedPath.startsWith(Paths.get(SECURE_DIR).toAbsolutePath()) || Files.isSymbolicLink(secureFilePath))
            throw new SecurityException("Access denied");
        if (!normalizedPath.getFileName().toString().startsWith(session.username + "_") ||
            Files.size(normalizedPath) > MAX_FILE_SIZE) throw new SecurityException("Access denied");
        byte[] combined = Files.readAllBytes(normalizedPath);
        if (combined.length < 32) throw new SecurityException("Access denied");
        SecretKey key = generateKey(password, session.username);
        byte[] encryptedContent = Arrays.copyOfRange(combined, 32, combined.length);
        if (!MessageDigest.isEqual(Arrays.copyOfRange(combined, 0, 32), generateSignature(encryptedContent, key))) throw new SecurityException("Access denied");
        return decryptData(encryptedContent, key);
    }

    public boolean deleteFile(String sessionId, Path secureFilePath) throws Exception {
        UserSession session = getValidSession(sessionId);
        if (!session.hasPermission("DELETE")) throw new SecurityException("Access denied");
        Path normalizedPath = secureFilePath.normalize().toAbsolutePath();
        if (!normalizedPath.startsWith(Paths.get(SECURE_DIR).toAbsolutePath())) throw new SecurityException("Access denied");
        if (!normalizedPath.getFileName().toString().startsWith(session.username + "_")) throw new SecurityException("Access denied");
        return Files.deleteIfExists(normalizedPath);
    }

    /** Generates encryption key from user credentials using SHA-256 hashing */
    private SecretKey generateKey(String password, String username) throws Exception {
        if (password == null || password.isEmpty()) throw new IllegalArgumentException("Password required");
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] userBytes = username.getBytes(StandardCharsets.UTF_8);
        byte[] passBytes = password.getBytes(StandardCharsets.UTF_8);
        byte[] combined = new byte[userBytes.length + passBytes.length];
        System.arraycopy(userBytes, 0, combined, 0, userBytes.length);
        System.arraycopy(passBytes, 0, combined, userBytes.length, passBytes.length);
        return new SecretKeySpec(Arrays.copyOf(md.digest(combined), KEY_SIZE / 8), KEY_ALG);
    }

    private byte[] encryptData(byte[] data, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance(ENCRYPTION_ALG);
        byte[] iv = new byte[GCM_IV_LENGTH];
        secureRandom.nextBytes(iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_LENGTH, iv));
        byte[] encrypted = cipher.doFinal(data);
        byte[] result = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, result, 0, iv.length);
        System.arraycopy(encrypted, 0, result, iv.length, encrypted.length);
        return result;
    }

    private byte[] decryptData(byte[] encryptedData, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance(ENCRYPTION_ALG);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_LENGTH, Arrays.copyOfRange(encryptedData, 0, GCM_IV_LENGTH)));
        return cipher.doFinal(Arrays.copyOfRange(encryptedData, GCM_IV_LENGTH, encryptedData.length));
    }

    private byte[] generateSignature(byte[] data, SecretKey key) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key);
        return mac.doFinal(data);
    }

    private String generateSessionId() {
        byte[] randomBytes = new byte[32];
        secureRandom.nextBytes(randomBytes);
        return Base64.getEncoder().encodeToString(randomBytes);
    }

    public void shutdown() {
        cleanupExecutor.shutdown();
        try { if (!cleanupExecutor.awaitTermination(5, TimeUnit.SECONDS)) cleanupExecutor.shutdownNow();
        } catch (InterruptedException e) { cleanupExecutor.shutdownNow(); Thread.currentThread().interrupt(); }
    }

    /** Restores a previously saved session from disk */
    public String restoreSession(Path sessionPath) throws Exception {
        Path normalizedPath = sessionPath.normalize().toAbsolutePath();
        if (!normalizedPath.startsWith(Paths.get(SESSION_DIR).toAbsolutePath()) || Files.size(normalizedPath) > 10240)
            throw new SecurityException("Access denied");
        UserSession session;
        try (ObjectInputStream ois = new ObjectInputStream(new FileInputStream(normalizedPath.toFile()))) {
            session = (UserSession) ois.readObject();
        }
        UserSession freshSession = new UserSession(session.username, session.permissions);
        String newSessionId = generateSessionId();
        activeSessions.put(newSessionId, freshSession);
        return newSessionId;
    }

    public List<Path> listUserFiles(String sessionId) throws IOException {
        UserSession session = getValidSession(sessionId);
        return Files.walk(Paths.get(SECURE_DIR), 1).filter(Files::isRegularFile).filter(p -> {
            try {
                return p.normalize().toAbsolutePath().startsWith(Paths.get(SECURE_DIR).toAbsolutePath()) && !Files.isSymbolicLink(p) &&
                    p.getFileName().toString().startsWith(session.username + "_");
            } catch (Exception e) { return false; }
        }).collect(Collectors.toList());
    }

    private UserSession getValidSession(String sessionId) throws SecurityException {
        if (sessionId == null || activeSessions.get(sessionId) == null) throw new SecurityException("Access denied");
        UserSession session = activeSessions.get(sessionId);
        if ((System.currentTimeMillis() - session.createdAt) >= SESSION_TIMEOUT) {
            activeSessions.remove(sessionId);
            throw new SecurityException("Access denied");
        }
        return session;
    }

    private void cleanupExpiredSessions() {
        long now = System.currentTimeMillis();
        activeSessions.entrySet().removeIf(entry -> (now - entry.getValue().createdAt) >= SESSION_TIMEOUT);
    }
}