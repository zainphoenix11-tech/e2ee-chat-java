package com.e2ee.client.store;

import com.e2ee.common.Envelope;
import com.e2ee.crypto.Rsa;
import com.e2ee.crypto.Signing;
import com.e2ee.server.AccountStore;

import javax.crypto.SecretKey;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Per-account encrypted contact book (max {@value #MAX_CONTACTS} contacts).
 *
 * <p>Directory keys returned by {@code LOOKUP_KEYS} are persisted alongside each contact solely for
 * mismatch detection when the peer sends their signed {@code hello}; server-supplied keys are
 * never treated as trusted or verified.
 */
public final class ContactStore {

    public static final int MAX_CONTACTS = 100;
    public static final String FILE_CONTACTS = "contacts.dat";
    private static final String AAD_CONTACTS = "contacts";

    public record Contact(
            String username,
            String rsaPublicKeyB64,
            String ecdsaPublicKeyB64,
            long addedAtMs) {

        public Contact {
            if (!AccountStore.isValidUsername(username)) {
                throw new IllegalArgumentException("Invalid contact username");
            }
            username = username.trim().toLowerCase(Locale.ROOT);
            if (rsaPublicKeyB64 == null || rsaPublicKeyB64.isBlank()
                    || ecdsaPublicKeyB64 == null || ecdsaPublicKeyB64.isBlank()) {
                throw new IllegalArgumentException("Contact directory keys must not be blank");
            }
        }
    }

    private final String selfUsername;
    private final Map<String, Contact> contacts = new LinkedHashMap<>();

    public ContactStore(String selfUsername) {
        this(selfUsername, List.of());
    }

    public ContactStore(String selfUsername, Collection<Contact> initialContacts) {
        if (selfUsername == null || selfUsername.isBlank()) {
            throw new IllegalArgumentException("Self username must not be blank");
        }
        this.selfUsername = canonicalize(selfUsername);
        if (initialContacts != null) {
            for (Contact c : initialContacts) {
                if (c != null && !c.username().equals(this.selfUsername) && contacts.size() < MAX_CONTACTS) {
                    contacts.put(c.username(), c);
                }
            }
        }
    }

    public static String canonicalize(String username) {
        return username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
    }

    public static String getDmRoomId(String userA, String userB) {
        return Envelope.getDmRoomId(userA, userB);
    }

    public static String[] parseDmRoomId(String roomId) {
        return Envelope.parseDmRoomId(roomId);
    }

    public static String getDmPeerFromRoomId(String roomId, String myUsername) {
        return Envelope.getDmPeerFromRoomId(roomId, myUsername);
    }

    public synchronized List<Contact> listContacts() {
        return List.copyOf(contacts.values());
    }

    public synchronized int size() {
        return contacts.size();
    }

    public synchronized boolean contains(String username) {
        return contacts.containsKey(canonicalize(username));
    }

    public synchronized Contact get(String username) {
        return contacts.get(canonicalize(username));
    }

    public synchronized Contact addContact(
            String usernameInput,
            String rsaPublicKeyB64,
            String ecdsaPublicKeyB64,
            long addedAtMs) throws GeneralSecurityException {
        if (usernameInput == null || !AccountStore.isValidUsername(usernameInput.trim())) {
            throw new IllegalArgumentException(
                    "Username must be 3-32 characters (letters, digits, underscores).");
        }
        String canonical = canonicalize(usernameInput);
        if (canonical.equals(selfUsername)) {
            throw new IllegalArgumentException("You cannot add yourself as a contact.");
        }
        if (contacts.containsKey(canonical)) {
            throw new IllegalArgumentException(canonical + " is already in your contacts.");
        }
        if (contacts.size() >= MAX_CONTACTS) {
            throw new IllegalStateException("Contact limit reached (max " + MAX_CONTACTS + ").");
        }
        validatePublicKeySpki(rsaPublicKeyB64, true);
        validatePublicKeySpki(ecdsaPublicKeyB64, false);

        Contact contact = new Contact(canonical, rsaPublicKeyB64, ecdsaPublicKeyB64, addedAtMs);
        contacts.put(canonical, contact);
        return contact;
    }

    public synchronized boolean removeContact(String usernameInput) {
        String canonical = canonicalize(usernameInput);
        return contacts.remove(canonical) != null;
    }

    public static void saveEncrypted(Path accountDir, SecretKey vaultKey, Collection<Contact> list)
            throws IOException, GeneralSecurityException {
        List<Contact> bounded = new ArrayList<>();
        if (list != null) {
            for (Contact c : list) {
                if (c != null) {
                    bounded.add(c);
                    if (bounded.size() >= MAX_CONTACTS) {
                        break;
                    }
                }
            }
        }
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.writeInt(bounded.size());
            for (Contact c : bounded) {
                out.writeUTF(c.username());
                out.writeUTF(c.rsaPublicKeyB64());
                out.writeUTF(c.ecdsaPublicKeyB64());
                out.writeLong(c.addedAtMs());
            }
            out.flush();
        }
        LocalVault.writeEncryptedRecord(
                accountDir.resolve(FILE_CONTACTS), vaultKey, AAD_CONTACTS, baos.toByteArray());
    }

    public static List<Contact> loadEncrypted(Path accountDir, SecretKey vaultKey)
            throws IOException, GeneralSecurityException {
        Path file = accountDir.resolve(FILE_CONTACTS);
        if (!Files.exists(file)) {
            return List.of();
        }
        byte[] plain = LocalVault.readEncryptedRecord(file, vaultKey, AAD_CONTACTS);
        List<Contact> out = new ArrayList<>();
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain))) {
            int count = in.readInt();
            if (count < 0 || count > MAX_CONTACTS) {
                throw new IOException("Invalid contact count: " + count);
            }
            for (int i = 0; i < count; i++) {
                String user = in.readUTF();
                String rsaB64 = in.readUTF();
                String ecdsaB64 = in.readUTF();
                long addedAt = in.readLong();
                out.add(new Contact(user, rsaB64, ecdsaB64, addedAt));
            }
        }
        return out;
    }

    private static void validatePublicKeySpki(String b64, boolean rsa) throws GeneralSecurityException {
        if (b64 == null || b64.isBlank()) {
            throw new GeneralSecurityException("Missing public key");
        }
        byte[] spki;
        try {
            spki = Base64.getDecoder().decode(b64);
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException("Invalid Base64 public key", e);
        }
        if (rsa) {
            Rsa.decodePublicKey(spki);
        } else {
            Signing.decodePublicKey(spki);
        }
    }
}
