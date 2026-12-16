package com.e2ee.client;

import com.e2ee.common.Control;
import com.e2ee.common.Envelope;

/**
 * Listener callbacks emitted by {@link ChatClient} from its reader/connection thread.
 * Swing UI callers should marshal updates onto the EDT via {@code SwingUtilities.invokeLater}.
 */
public interface ChatClientListener {

    default void onConnected() {
    }

    default void onDisconnected(String reason) {
    }

    default void onReconnecting(int attempt, long delayMs) {
    }

    default void onControl(Control control) {
    }

    default void onEnvelope(Envelope envelope, byte[] rawPayload) {
    }

    default void onEnvelopeSent(Envelope envelope, byte[] rawPayload) {
    }

    default void onError(String message) {
    }
}
