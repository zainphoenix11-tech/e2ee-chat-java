package com.e2ee.client.ui;

import com.e2ee.common.TlsSocketFactory;

import javax.swing.SwingUtilities;

/**
 * Desktop client entry point.
 */
public final class ClientApp {

    private ClientApp() {
    }

    public static void main(String[] args) {
        applyCliTlsProperties(args);
        SwingUtilities.invokeLater(() -> {
            DarkTheme.apply();
            new LoginFrame().setVisible(true);
        });
    }

    private static void applyCliTlsProperties(String[] args) {
        if (args == null || args.length == 0) {
            return;
        }
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("--tls".equals(arg)) {
                System.setProperty(TlsSocketFactory.PROP_TLS_ENABLED, "true");
            } else if ("--trust-all".equals(arg)) {
                System.setProperty(TlsSocketFactory.PROP_TLS_ENABLED, "true");
                System.setProperty(TlsSocketFactory.PROP_TRUST_ALL, "true");
            } else if ("--truststore".equals(arg) && i + 1 < args.length) {
                System.setProperty(TlsSocketFactory.PROP_TLS_ENABLED, "true");
                System.setProperty(TlsSocketFactory.PROP_TRUSTSTORE, args[++i]);
            } else if ("--truststore-pass".equals(arg) && i + 1 < args.length) {
                System.setProperty(TlsSocketFactory.PROP_TRUSTSTORE_PASS, args[++i]);
            }
        }
    }
}
