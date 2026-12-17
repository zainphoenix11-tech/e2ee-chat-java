package com.e2ee.client.store;

import com.e2ee.common.Envelope;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Generates harmless in-memory decoy contacts and chat histories for duress mode (Spec 3.4).
 *
 * <p>Security invariants:
 * <ul>
 *   <li>Held strictly in memory: never written to disk and never sent over the network.</li>
 *   <li>Avoids any "duress" or "decoy" wording so the window looks identical to an offline
 *       account session.</li>
 * </ul>
 */
public final class DecoyData {

    public record DecoySession(
            String username,
            List<ContactStore.Contact> contacts,
            Map<String, List<AccountStorage.StoredMessage>> roomHistories,
            Map<String, Boolean> verifiedPeers,
            String initialRoomId) {
    }

    private DecoyData() {
    }

    public static DecoySession create(String usernameInput) {
        return create(usernameInput, System.currentTimeMillis());
    }

    public static DecoySession create(String usernameInput, long nowMs) {
        String username = usernameInput == null ? "user" : usernameInput.trim().toLowerCase(Locale.ROOT);
        if (username.isEmpty()) {
            username = "user";
        }
        long minute = 60_000L;
        long hour = 60L * minute;

        List<ContactStore.Contact> contacts = List.of(
                new ContactStore.Contact(
                        "mum",
                        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmum",
                        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEmum",
                        nowMs - 14L * 24L * hour),
                new ContactStore.Contact(
                        "ravi",
                        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAravi",
                        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEravi",
                        nowMs - 10L * 24L * hour),
                new ContactStore.Contact(
                        "study_group",
                        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAstudy",
                        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEstudy",
                        nowMs - 7L * 24L * hour));

        String mumRoom = Envelope.getDmRoomId(username, "mum");
        String raviRoom = Envelope.getDmRoomId(username, "ravi");
        String studyRoom = Envelope.getDmRoomId(username, "study_group");

        Map<String, List<AccountStorage.StoredMessage>> histories = new LinkedHashMap<>();
        histories.put(mumRoom, List.of(
                new AccountStorage.StoredMessage(
                        "mum",
                        "Hey, are you coming home for dinner on Sunday?",
                        nowMs - 5L * hour,
                        false,
                        0L),
                new AccountStorage.StoredMessage(
                        username,
                        "Yes! Should I pick up bread or fruit on the way?",
                        nowMs - 4L * hour - 42L * minute,
                        true,
                        0L),
                new AccountStorage.StoredMessage(
                        "mum",
                        "Just some bananas and milk please. See you around 6.",
                        nowMs - 4L * hour - 35L * minute,
                        false,
                        0L)));

        histories.put(raviRoom, List.of(
                new AccountStorage.StoredMessage(
                        "ravi",
                        "Did you finish the lab 3 writeup yet?",
                        nowMs - 2L * hour - 20L * minute,
                        false,
                        0L),
                new AccountStorage.StoredMessage(
                        username,
                        "Almost done, just formatting the last table. Grabbing coffee after.",
                        nowMs - 2L * hour - 10L * minute,
                        true,
                        0L),
                new AccountStorage.StoredMessage(
                        "ravi",
                        "Nice, ping me when you're free tomorrow morning.",
                        nowMs - 95L * minute,
                        false,
                        0L)));

        histories.put(studyRoom, List.of(
                new AccountStorage.StoredMessage(
                        "study_group",
                        "Reminder: midterm review session moved to room 204 at 3pm.",
                        nowMs - 26L * hour,
                        false,
                        0L),
                new AccountStorage.StoredMessage(
                        username,
                        "Got it, bringing my notes from chapter 4 and 5.",
                        nowMs - 25L * hour - 40L * minute,
                        true,
                        0L),
                new AccountStorage.StoredMessage(
                        "study_group",
                        "Thanks! Let's review the practice sheet first.",
                        nowMs - 25L * hour - 15L * minute,
                        false,
                        0L)));

        Map<String, Boolean> verifiedPeers = Map.of(
                "mum", Boolean.TRUE,
                "ravi", Boolean.TRUE,
                "study_group", Boolean.FALSE);

        return new DecoySession(username, contacts, histories, verifiedPeers, mumRoom);
    }
}
