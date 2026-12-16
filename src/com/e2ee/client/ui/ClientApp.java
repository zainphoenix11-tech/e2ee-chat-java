package com.e2ee.client.ui;

import javax.swing.SwingUtilities;

/**
 * Desktop client entry point.
 */
public final class ClientApp {

    private ClientApp() {
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> {
            DarkTheme.apply();
            new ConnectFrame().setVisible(true);
        });
    }
}
