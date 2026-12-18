package com.e2ee.client.ui;

import com.e2ee.client.LanDiscovery;
import com.e2ee.client.P2PPeerTransport;

import javax.swing.BorderFactory;
import javax.swing.DefaultListCellRenderer;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Direct P2P LAN discovery &amp; manual Connect-to-IP dialog (Spec 4.3).
 *
 * <p>Displays UDP multicast peers discovered on {@code 230.0.0.1:45678}, provides a manual
 * host:port fallback when campus/corporate Wi-Fi blocks multicast, and manages active direct TCP
 * peer connections.
 */
public final class P2PConnectDialog extends JDialog
        implements LanDiscovery.Listener, P2PPeerTransport.Listener {

    private static final long serialVersionUID = 1L;

    public interface Actions {
        void onOpenP2pRoom(String p2pRoomId);
    }

    private final P2PPeerTransport transport;
    private final LanDiscovery discovery;
    private final Actions actions;

    private final JLabel localEndpointLabel = new JLabel();
    private final JLabel discoveryStatusLabel = new JLabel("Initializing LAN discovery...");
    private final DefaultListModel<LanDiscovery.DiscoveredPeer> discoveredModel =
            new DefaultListModel<>();
    private final JList<LanDiscovery.DiscoveredPeer> discoveredList = new JList<>(discoveredModel);

    private final JTextField hostField = new JTextField("127.0.0.1", 16);
    private final JTextField portField = new JTextField(6);
    private final JButton connectSelectedBtn = new JButton("Connect Selected");
    private final JButton announceBtn = new JButton("Refresh / Announce");
    private final JButton connectManualBtn = new JButton("Connect to IP");

    private final DefaultListModel<P2PPeerTransport.PeerInfo> connectedModel =
            new DefaultListModel<>();
    private final JList<P2PPeerTransport.PeerInfo> connectedList = new JList<>(connectedModel);
    private final JButton openChatBtn = new JButton("Open Chat");
    private final JButton disconnectBtn = new JButton("Disconnect");
    private final JLabel statusLabel = new JLabel(" ");

    public P2PConnectDialog(
            JFrame owner,
            P2PPeerTransport transport,
            LanDiscovery discovery,
            Actions actions) {
        super(owner, "Direct P2P LAN Mode (Bypass Central Server)", false);
        this.transport = transport;
        this.discovery = discovery;
        this.actions = actions;

        setMinimumSize(new Dimension(620, 540));
        buildUi();
        refreshLocalInfo();
        refreshLists();

        if (this.discovery != null) {
            this.discovery.addListener(this);
        }
        if (this.transport != null) {
            this.transport.addListener(this);
        }
        pack();
        setLocationRelativeTo(owner);
    }

    private void buildUi() {
        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBackground(DarkTheme.BG_PANEL);
        root.setBorder(BorderFactory.createEmptyBorder(12, 14, 12, 14));

        // Top: Local listening endpoint + multicast status.
        JPanel infoCard = new JPanel(new BorderLayout(8, 6));
        infoCard.setBackground(DarkTheme.BG_SURFACE);
        infoCard.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)));

        JPanel endpointRow = new JPanel(new BorderLayout(8, 0));
        endpointRow.setOpaque(false);
        localEndpointLabel.setFont(DarkTheme.UI_FONT_BOLD);
        localEndpointLabel.setForeground(DarkTheme.TEXT_PRIMARY);
        JButton copyBtn = new JButton("Copy IP:Port");
        DarkTheme.styleButton(copyBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(3, 10, 3, 10));
        copyBtn.addActionListener(e -> copyPrimaryEndpoint());
        endpointRow.add(localEndpointLabel, BorderLayout.CENTER);
        endpointRow.add(copyBtn, BorderLayout.EAST);

        discoveryStatusLabel.setFont(DarkTheme.UI_FONT);
        discoveryStatusLabel.setForeground(DarkTheme.ACCENT);

        infoCard.add(endpointRow, BorderLayout.NORTH);
        infoCard.add(discoveryStatusLabel, BorderLayout.SOUTH);
        root.add(infoCard, BorderLayout.NORTH);

        // Center: Discovered LAN peers + Manual Connect-to-IP + Active P2P connections.
        JPanel center = new JPanel(new GridBagLayout());
        center.setBackground(DarkTheme.BG_PANEL);
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridx = 0;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.BOTH;

        // 1. Discovered LAN peers.
        gbc.gridy = 0;
        gbc.weighty = 0.48;
        gbc.insets = new Insets(0, 0, 8, 0);
        center.add(buildDiscoveredSection(), gbc);

        // 2. Manual Connect to IP fallback.
        gbc.gridy = 1;
        gbc.weighty = 0.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.insets = new Insets(0, 0, 8, 0);
        center.add(buildManualConnectSection(), gbc);

        // 3. Active P2P connections.
        gbc.gridy = 2;
        gbc.weighty = 0.42;
        gbc.fill = GridBagConstraints.BOTH;
        gbc.insets = new Insets(0, 0, 0, 0);
        center.add(buildConnectedSection(), gbc);

        root.add(center, BorderLayout.CENTER);

        // Footer: status + Close button.
        JPanel footer = new JPanel(new BorderLayout(8, 0));
        footer.setBackground(DarkTheme.BG_PANEL);
        statusLabel.setForeground(DarkTheme.TEXT_MUTED);
        statusLabel.setFont(DarkTheme.UI_FONT);
        JButton closeBtn = new JButton("Close");
        DarkTheme.styleButton(closeBtn, DarkTheme.ButtonStyle.SECONDARY);
        closeBtn.addActionListener(e -> setVisible(false));
        footer.add(statusLabel, BorderLayout.CENTER);
        footer.add(closeBtn, BorderLayout.EAST);
        root.add(footer, BorderLayout.SOUTH);

        setContentPane(root);
    }

    private JPanel buildDiscoveredSection() {
        JPanel panel = new JPanel(new BorderLayout(0, 6));
        panel.setBackground(DarkTheme.BG_PANEL);

        JPanel header = new JPanel(new BorderLayout(6, 0));
        header.setBackground(DarkTheme.BG_PANEL);
        JLabel title = new JLabel("Discovered LAN Peers (UDP Multicast 230.0.0.1:45678)");
        title.setFont(DarkTheme.UI_FONT_BOLD);
        title.setForeground(DarkTheme.TEXT_PRIMARY);

        JPanel btns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        btns.setBackground(DarkTheme.BG_PANEL);
        DarkTheme.styleButton(announceBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(3, 10, 3, 10));
        announceBtn.addActionListener(e -> {
            if (discovery != null) {
                discovery.announceNow();
                setStatus("Broadcast signed LAN hello announcement.", false);
            }
        });
        DarkTheme.styleButton(
                connectSelectedBtn, DarkTheme.ButtonStyle.PRIMARY, new Insets(3, 10, 3, 10));
        connectSelectedBtn.setEnabled(false);
        connectSelectedBtn.addActionListener(e -> connectToSelectedDiscovered());
        btns.add(announceBtn);
        btns.add(connectSelectedBtn);

        header.add(title, BorderLayout.WEST);
        header.add(btns, BorderLayout.EAST);
        panel.add(header, BorderLayout.NORTH);

        discoveredList.setBackground(DarkTheme.BG_SURFACE);
        discoveredList.setForeground(DarkTheme.TEXT_PRIMARY);
        discoveredList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        discoveredList.setCellRenderer(new DiscoveredCellRenderer());
        discoveredList.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                connectSelectedBtn.setEnabled(discoveredList.getSelectedValue() != null);
            }
        });
        discoveredList.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && discoveredList.getSelectedValue() != null) {
                    connectToSelectedDiscovered();
                }
            }
        });
        panel.add(new JScrollPane(discoveredList), BorderLayout.CENTER);
        return panel;
    }

    private JPanel buildManualConnectSection() {
        JPanel panel = new JPanel(new BorderLayout(8, 6));
        panel.setBackground(DarkTheme.BG_SURFACE);
        panel.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)));

        JLabel title = new JLabel("Manual Connect to IP (Fallback if Wi-Fi blocks multicast)");
        title.setFont(DarkTheme.UI_FONT_BOLD);
        title.setForeground(DarkTheme.TEXT_PRIMARY);
        panel.add(title, BorderLayout.NORTH);

        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        row.setOpaque(false);

        JLabel ipLbl = new JLabel("IP / Host:");
        ipLbl.setForeground(DarkTheme.TEXT_PRIMARY);
        hostField.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(4, 6, 4, 6)));

        JLabel portLbl = new JLabel("TCP Port:");
        portLbl.setForeground(DarkTheme.TEXT_PRIMARY);
        portField.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(4, 6, 4, 6)));
        portField.addActionListener(e -> connectManual());

        DarkTheme.styleButton(connectManualBtn, DarkTheme.ButtonStyle.PRIMARY);
        connectManualBtn.addActionListener(e -> connectManual());

        row.add(ipLbl);
        row.add(hostField);
        row.add(portLbl);
        row.add(portField);
        row.add(connectManualBtn);
        panel.add(row, BorderLayout.CENTER);
        return panel;
    }

    private JPanel buildConnectedSection() {
        JPanel panel = new JPanel(new BorderLayout(0, 6));
        panel.setBackground(DarkTheme.BG_PANEL);

        JPanel header = new JPanel(new BorderLayout(6, 0));
        header.setBackground(DarkTheme.BG_PANEL);
        JLabel title = new JLabel("Active Direct P2P Connections");
        title.setFont(DarkTheme.UI_FONT_BOLD);
        title.setForeground(DarkTheme.TEXT_PRIMARY);

        JPanel btns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        btns.setBackground(DarkTheme.BG_PANEL);
        DarkTheme.styleButton(openChatBtn, DarkTheme.ButtonStyle.PRIMARY, new Insets(3, 10, 3, 10));
        openChatBtn.setEnabled(false);
        openChatBtn.addActionListener(e -> {
            P2PPeerTransport.PeerInfo selected = connectedList.getSelectedValue();
            if (selected != null && actions != null) {
                actions.onOpenP2pRoom(selected.p2pRoomId());
                setVisible(false);
            }
        });
        DarkTheme.styleButton(disconnectBtn, DarkTheme.ButtonStyle.DANGER, new Insets(3, 10, 3, 10));
        disconnectBtn.setEnabled(false);
        disconnectBtn.addActionListener(e -> {
            P2PPeerTransport.PeerInfo selected = connectedList.getSelectedValue();
            if (selected != null && transport != null) {
                transport.disconnectPeer(selected.userId());
            }
        });
        btns.add(openChatBtn);
        btns.add(disconnectBtn);

        header.add(title, BorderLayout.WEST);
        header.add(btns, BorderLayout.EAST);
        panel.add(header, BorderLayout.NORTH);

        connectedList.setBackground(DarkTheme.BG_SURFACE);
        connectedList.setForeground(DarkTheme.TEXT_PRIMARY);
        connectedList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        connectedList.setCellRenderer(new ConnectedCellRenderer());
        connectedList.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                boolean hasSel = connectedList.getSelectedValue() != null;
                openChatBtn.setEnabled(hasSel);
                disconnectBtn.setEnabled(hasSel);
            }
        });
        connectedList.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && connectedList.getSelectedValue() != null && actions != null) {
                    actions.onOpenP2pRoom(connectedList.getSelectedValue().p2pRoomId());
                    setVisible(false);
                }
            }
        });
        panel.add(new JScrollPane(connectedList), BorderLayout.CENTER);
        return panel;
    }

    public void refreshLocalInfo() {
        int port = transport != null ? transport.getListenPort() : 0;
        List<String> addrs = LanDiscovery.getLocalLanAddresses();
        String primary = addrs.isEmpty() ? "127.0.0.1" : addrs.get(0);
        StringBuilder sb = new StringBuilder("Your P2P TCP Address: ");
        sb.append(primary).append(":").append(port);
        if (addrs.size() > 1) {
            sb.append("   (all: ").append(String.join(", ", addrs)).append(")");
        }
        localEndpointLabel.setText(sb.toString());

        if (discovery != null) {
            if (discovery.isMulticastActive()) {
                discoveryStatusLabel.setText(
                        "LAN multicast discovery active on 230.0.0.1:45678");
                discoveryStatusLabel.setForeground(DarkTheme.SUCCESS_FG);
            } else {
                discoveryStatusLabel.setText(
                        "Multicast discovery inactive/blocked. Use Manual Connect to IP below.");
                discoveryStatusLabel.setForeground(DarkTheme.WARNING_FG);
            }
        }
    }

    public void refreshLists() {
        discoveredModel.clear();
        if (discovery != null) {
            for (LanDiscovery.DiscoveredPeer peer : discovery.getDiscoveredPeers()) {
                discoveredModel.addElement(peer);
            }
        }
        connectedModel.clear();
        if (transport != null) {
            for (P2PPeerTransport.PeerInfo info : transport.getConnectedPeers()) {
                connectedModel.addElement(info);
            }
        }
        connectSelectedBtn.setEnabled(discoveredList.getSelectedValue() != null);
        boolean hasConn = connectedList.getSelectedValue() != null;
        openChatBtn.setEnabled(hasConn);
        disconnectBtn.setEnabled(hasConn);
    }

    private void copyPrimaryEndpoint() {
        int port = transport != null ? transport.getListenPort() : 0;
        List<String> addrs = LanDiscovery.getLocalLanAddresses();
        String primary = addrs.isEmpty() ? "127.0.0.1" : addrs.get(0);
        String text = primary + ":" + port;
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
        setStatus("Copied " + text + " to clipboard.", false);
    }

    private void connectToSelectedDiscovered() {
        LanDiscovery.DiscoveredPeer peer = discoveredList.getSelectedValue();
        if (peer == null) {
            return;
        }
        dialPeerAsync(peer.host(), peer.tcpPort(), peer.userId());
    }

    private void connectManual() {
        String host = hostField.getText().trim();
        String portText = portField.getText().trim();
        if (host.isEmpty()) {
            setStatus("Enter a peer IP or hostname.", true);
            return;
        }
        int port;
        try {
            port = Integer.parseInt(portText);
        } catch (NumberFormatException ex) {
            setStatus("Port must be a number between 1 and 65535.", true);
            return;
        }
        if (port <= 0 || port > 65535) {
            setStatus("Port must be between 1 and 65535.", true);
            return;
        }
        dialPeerAsync(host, port, host + ":" + port);
    }

    private void dialPeerAsync(String host, int port, String label) {
        if (transport == null || !transport.isRunning()) {
            setStatus("P2P transport is not running.", true);
            return;
        }
        setBusy(true, "Connecting directly to " + label + " (" + host + ":" + port + ")...");
        SwingWorker<P2PPeerTransport.PeerInfo, Void> worker = new SwingWorker<>() {
            private Exception failure;

            @Override
            protected P2PPeerTransport.PeerInfo doInBackground() {
                try {
                    return transport.connectToPeer(host, port).get(8, TimeUnit.SECONDS);
                } catch (Exception ex) {
                    failure = ex;
                    return null;
                }
            }

            @Override
            protected void done() {
                setBusy(false, null);
                if (failure != null) {
                    Throwable cause = failure.getCause() != null ? failure.getCause() : failure;
                    setStatus("Direct P2P connect failed: " + cause.getMessage(), true);
                    refreshLists();
                    return;
                }
                try {
                    P2PPeerTransport.PeerInfo info = get();
                    refreshLists();
                    if (info != null) {
                        setStatus("Connected directly to " + info.userId() + " [Direct P2P]", false);
                        if (actions != null) {
                            actions.onOpenP2pRoom(info.p2pRoomId());
                        }
                    }
                } catch (Exception ex) {
                    setStatus("Direct P2P connect failed: " + ex.getMessage(), true);
                }
            }
        };
        worker.execute();
    }

    private void setBusy(boolean busy, String message) {
        connectManualBtn.setEnabled(!busy);
        connectSelectedBtn.setEnabled(!busy && discoveredList.getSelectedValue() != null);
        if (message != null) {
            setStatus(message, false);
        }
    }

    private void setStatus(String message, boolean error) {
        statusLabel.setText(message);
        statusLabel.setForeground(error ? DarkTheme.DANGER_FG : DarkTheme.SUCCESS_FG);
    }

    @Override
    public void onPeersUpdated(List<LanDiscovery.DiscoveredPeer> peers) {
        SwingUtilities.invokeLater(this::refreshLists);
    }

    @Override
    public void onDiscoveryStatus(String message, boolean multicastActive) {
        SwingUtilities.invokeLater(() -> {
            discoveryStatusLabel.setText(message);
            discoveryStatusLabel.setForeground(
                    multicastActive ? DarkTheme.SUCCESS_FG : DarkTheme.WARNING_FG);
        });
    }

    @Override
    public void onPeerConnected(P2PPeerTransport.PeerInfo peer) {
        SwingUtilities.invokeLater(() -> {
            refreshLists();
            setStatus("Direct P2P connected: " + peer.userId() + " (" + peer.remoteHost() + ")", false);
        });
    }

    @Override
    public void onPeerDisconnected(P2PPeerTransport.PeerInfo peer, String reason) {
        SwingUtilities.invokeLater(this::refreshLists);
    }

    @Override
    public void dispose() {
        if (discovery != null) {
            discovery.removeListener(this);
        }
        if (transport != null) {
            transport.removeListener(this);
        }
        super.dispose();
    }

    private final class DiscoveredCellRenderer extends DefaultListCellRenderer {
        private static final long serialVersionUID = 1L;

        @Override
        public Component getListCellRendererComponent(
                JList<?> list, Object value, int index, boolean isSelected, boolean cellHasFocus) {
            JLabel lbl = (JLabel) super.getListCellRendererComponent(
                    list, value, index, isSelected, cellHasFocus);
            if (value instanceof LanDiscovery.DiscoveredPeer peer) {
                boolean connected = transport != null && transport.isPeerConnected(peer.userId());
                lbl.setText(peer.userId() + "   [" + peer.host() + ":" + peer.tcpPort() + "]"
                        + (connected ? "   (Connected)" : ""));
                if (!isSelected) {
                    lbl.setForeground(connected ? DarkTheme.SUCCESS_FG : DarkTheme.TEXT_PRIMARY);
                }
            }
            lbl.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
            return lbl;
        }
    }

    private static final class ConnectedCellRenderer extends DefaultListCellRenderer {
        private static final long serialVersionUID = 1L;

        @Override
        public Component getListCellRendererComponent(
                JList<?> list, Object value, int index, boolean isSelected, boolean cellHasFocus) {
            JLabel lbl = (JLabel) super.getListCellRendererComponent(
                    list, value, index, isSelected, cellHasFocus);
            if (value instanceof P2PPeerTransport.PeerInfo peer) {
                lbl.setText(peer.userId() + "   —   " + peer.remoteHost() + ":" + peer.remotePort()
                        + "   [Direct P2P]");
                if (!isSelected) {
                    lbl.setForeground(DarkTheme.SUCCESS_FG);
                }
            }
            lbl.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
            return lbl;
        }
    }
}
