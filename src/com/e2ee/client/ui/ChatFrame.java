package com.e2ee.client.ui;

import com.e2ee.client.AuthClient;
import com.e2ee.client.ChatClient;
import com.e2ee.client.ChatClientListener;
import com.e2ee.client.CodePadCodec;
import com.e2ee.client.DummyTrafficScheduler;
import com.e2ee.client.E2eeSession;
import com.e2ee.client.EphemeralMessageManager;
import com.e2ee.client.FileTransferManager;
import com.e2ee.client.LanDiscovery;
import com.e2ee.client.MailboxSyncClient;
import com.e2ee.client.P2PPeerTransport;
import com.e2ee.client.WhiteboardCodec;
import com.e2ee.client.store.AccountStorage;
import com.e2ee.client.store.ContactStore;
import com.e2ee.client.store.DecoyData;
import com.e2ee.common.Control;
import com.e2ee.common.Envelope;
import com.e2ee.common.FileTransferProtocol;
import com.e2ee.crypto.Fingerprint;
import com.e2ee.crypto.GroupVault;
import com.e2ee.crypto.Keybook;

import javax.crypto.SecretKey;
import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JCheckBoxMenuItem;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Insets;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * End-to-End Encrypted chat window (Phases J2-J5).
 *
 * <p>Manages encrypted contacts ({@link ContactStore}), auto-joined {@code dm:<a>:<b>} direct chats,
 * group rooms, per-peer {@link Keybook} trust &amp; key-change blocking across all rooms,
 * unread counts, restored encrypted history, and offline direct-chat guards.
 */
public final class ChatFrame extends JFrame implements ChatClientListener {

    private static final long serialVersionUID = 1L;

    private final ChatClient client;
    private final E2eeSession session;
    private final AccountStorage accountStorage;
    private final SecretKey vaultKey;
    private final ContactStore contactStore;
    private final boolean decoyMode;
    private final boolean p2pOnlyMode;
    private final Map<String, Boolean> decoyVerifiedPeers;
    private final EphemeralMessageManager ephemeralManager = new EphemeralMessageManager();
    private final FileTransferManager fileTransferManager = new FileTransferManager();
    private final Map<String, List<AccountStorage.StoredMessage>> roomHistories = new LinkedHashMap<>();
    private final List<AccountStorage.ReceivedShare> receivedShares = new ArrayList<>();
    private final Map<String, List<String>> presenceByRoom = new LinkedHashMap<>();
    private final Map<String, P2PPeerTransport.PeerInfo> p2pPeersByRoom = new LinkedHashMap<>();
    private final Map<String, Integer> unreadByRoom = new LinkedHashMap<>();
    private final Set<String> joinedGroupRooms = new LinkedHashSet<>();
    private final ExecutorService persistExecutor;
    private final ExecutorService fileSendExecutor;
    private final P2PPeerTransport p2pTransport;
    private final MailboxSyncClient mailboxSyncClient;
    private final Set<CompletableFuture<Boolean>> pendingMailboxSaves = ConcurrentHashMap.newKeySet();
    private volatile boolean shuttingDown;
    private LanDiscovery lanDiscovery;
    private final Set<String> currentRoomMembers = new LinkedHashSet<>();
    private volatile String currentRoom;

    private final JLabel e2eeBanner = new JLabel();
    private final ModernUi.PillBadge directP2pBadge =
            new ModernUi.PillBadge("Direct P2P", ModernUi.PillBadge.Tone.SUCCESS, true);
    private final ModernUi.PillBadge mailboxBadge =
            new ModernUi.PillBadge("", ModernUi.PillBadge.Tone.ACCENT, false);
    private final JLabel statusLabel = new JLabel("Connecting...");
    private final JLabel roomLabel = new JLabel();
    private final ModernUi.RoundedNoticeBanner offlineBanner = new ModernUi.RoundedNoticeBanner();
    private final JTabbedPane conversationTabs = new JTabbedPane();
    private final CodeMessagePane transcriptPane = new CodeMessagePane();
    private final FileTransferPanel fileTransferPanel = new FileTransferPanel();
    private final WhiteboardPanel whiteboardPanel;
    private final CodePadPanel codePadPanel;
    private final DefaultListModel<String> membersModel = new DefaultListModel<>();
    private final JList<String> membersList = new JList<>(membersModel);
    private final JButton verifyPeerButton = new JButton("Verify Peer");
    private final JTextArea messageArea = new JTextArea(2, 20);
    private final JButton sendFileButton = new JButton("Send File...");
    private final JComboBox<EphemeralMessageManager.TimerOption> timerCombo =
            new JComboBox<>(EphemeralMessageManager.TimerOption.values());
    private final JButton sendButton = new JButton("Send");
    private final JButton menuButton = new JButton("Menu");
    private final JButton p2pButton = new JButton("LAN / P2P");
    private final JButton groupVaultButton = new JButton("Group Vault");
    private final JButton settingsButton = new JButton("Settings");
    private final JButton trafficMonitorBtn = new JButton("Traffic Monitor");
    private final JButton inspectorBtn = new JButton("What Server Sees");
    private JButton disconnectBtn;
    private final ServerInspectorDialog inspectorDialog;
    private final TrafficMonitorPanel trafficMonitorPanel;
    private final JDialog trafficMonitorDialog;
    private final DummyTrafficScheduler dummyTrafficScheduler;
    private AccountStorage.TrafficPaddingSettings trafficPaddingSettings;
    private volatile DummyTarget dummyTargetSnapshot;
    private GroupVaultDialog groupVaultDialog;
    private P2PConnectDialog p2pDialog;
    private final KeyChangeBanner keyChangeBanner;
    private final SidebarPanel sidebarPanel;
    private Timer fileTimeoutTimer;

    private ModernUi.AmbientPanel ambientRoot;
    private ModernUi.ModernCardPanel e2eeBannerCard;
    private JPanel topStack;
    private JPanel rightHeader;
    private ModernUi.ModernPopupMenu headerMenuPopup;
    private JCheckBoxMenuItem menuShowToolbarCheckItem;
    private JCheckBoxMenuItem menuShowE2eeCheckItem;
    private JLabel timerLabel;
    private JLabel membersHeader;
    private JScrollPane transcriptScroll;
    private JScrollPane messageScroll;
    private JScrollPane membersScroll;
    private StatusTone statusTone = StatusTone.MUTED;
    private MailboxTone mailboxTone = MailboxTone.ACCENT;
    private Runnable themeUnsub;
    private Runnable uiPrefsUnsub;

    private enum StatusTone {
        MUTED,
        ACCENT,
        SUCCESS,
        WARNING,
        DANGER
    }

    private enum MailboxTone {
        ACCENT,
        SUCCESS,
        WARNING,
        DANGER
    }

    private record DummyTarget(String roomId, List<String> members) {
    }

    public ChatFrame(ChatClient client, String initialRoom) {
        this(client, initialRoom, null, null);
    }

    /**
     * Opens an offline, in-memory decoy session after a duress password login (Spec 3.4).
     * Performs zero network calls and zero disk writes.
     */
    public ChatFrame(DecoyData.DecoySession decoy) {
        super("E2EE Chat - " + decoy.username());
        this.client = null;
        this.accountStorage = null;
        this.vaultKey = null;
        this.decoyMode = true;
        this.decoyVerifiedPeers = Map.copyOf(decoy.verifiedPeers());
        this.session = new E2eeSession(decoy.username());
        this.contactStore = new ContactStore(decoy.username(), decoy.contacts());
        for (Map.Entry<String, List<AccountStorage.StoredMessage>> entry
                : decoy.roomHistories().entrySet()) {
            this.roomHistories.put(entry.getKey(), new ArrayList<>(entry.getValue()));
        }
        this.p2pOnlyMode = false;
        this.p2pTransport = null;
        this.mailboxSyncClient = null;
        this.persistExecutor = null;
        this.fileSendExecutor = null;
        this.currentRoom = decoy.initialRoomId() == null ? "" : decoy.initialRoomId();
        this.whiteboardPanel = new WhiteboardPanel(this::sendWhiteboardPayload);
        this.codePadPanel = new CodePadPanel(session.getUserId(), this::sendCodePadState);
        this.inspectorDialog = new ServerInspectorDialog(this);
        this.trafficPaddingSettings = new AccountStorage.TrafficPaddingSettings(true, false, 3_000L);
        this.session.setTrafficPaddingEnabled(true);
        this.trafficMonitorPanel = createTrafficMonitorPanel();
        this.trafficMonitorDialog = this.trafficMonitorPanel.createDialog(this);
        this.dummyTrafficScheduler = createDummyScheduler(false, 3_000L);
        this.keyChangeBanner = createKeyChangeBanner();
        this.sidebarPanel = createSidebarPanel(true, true, false);

        statusLabel.setText("Offline");
        statusTone = StatusTone.MUTED;
        statusLabel.setForeground(ThemeManager.current().textMuted);
        initWindowLayoutAndTimers();
    }

    /**
     * Opens offline P2P Direct LAN Mode without a central server (Spec 4.3).
     */
    public ChatFrame(
            String p2pUsername,
            AccountStorage accountStorage,
            AccountStorage.UnlockedAccount unlocked) {
        super("E2EE Chat (Direct P2P LAN) - "
                + (unlocked != null ? unlocked.username() : p2pUsername));
        this.client = null;
        this.accountStorage = accountStorage;
        this.vaultKey = unlocked != null ? unlocked.vaultKey() : null;
        this.decoyMode = false;
        this.p2pOnlyMode = true;
        this.decoyVerifiedPeers = Map.of();
        this.session = unlocked != null
                ? new E2eeSession(unlocked)
                : new E2eeSession(p2pUsername);
        this.contactStore = unlocked != null
                ? new ContactStore(session.getUserId(), unlocked.contacts())
                : new ContactStore(session.getUserId());
        if (unlocked != null) {
            for (Map.Entry<String, List<AccountStorage.StoredMessage>> entry
                    : unlocked.roomHistories().entrySet()) {
                this.roomHistories.put(entry.getKey(), new ArrayList<>(entry.getValue()));
            }
            if (unlocked.receivedShares() != null) {
                this.receivedShares.addAll(unlocked.receivedShares());
            }
        }
        this.persistExecutor = accountStorage != null
                ? Executors.newSingleThreadExecutor(r -> {
                    Thread t = new Thread(r, "e2ee-vault-persist");
                    t.setDaemon(true);
                    return t;
                })
                : null;
        this.fileSendExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "e2ee-file-send");
            t.setDaemon(true);
            return t;
        });
        this.currentRoom = "";
        this.whiteboardPanel = new WhiteboardPanel(this::sendWhiteboardPayload);
        this.codePadPanel = new CodePadPanel(session.getUserId(), this::sendCodePadState);
        this.inspectorDialog = new ServerInspectorDialog(this);
        this.trafficPaddingSettings = loadInitialTrafficSettings(accountStorage, vaultKey);
        this.session.setTrafficPaddingEnabled(this.trafficPaddingSettings.paddingEnabled());
        this.trafficMonitorPanel = createTrafficMonitorPanel();
        this.trafficMonitorDialog = this.trafficMonitorPanel.createDialog(this);
        this.dummyTrafficScheduler = createDummyScheduler(
                this.trafficPaddingSettings.dummyEnabled(),
                this.trafficPaddingSettings.dummyIntervalMs());
        this.keyChangeBanner = createKeyChangeBanner();
        this.sidebarPanel = createSidebarPanel(accountStorage != null, false, true);
        this.p2pTransport = new P2PPeerTransport(session, 0);
        this.mailboxSyncClient = null;

        statusLabel.setText("P2P LAN Mode (No Server)");
        statusTone = StatusTone.SUCCESS;
        statusLabel.setForeground(ThemeManager.current().verifiedFg);
        startP2pServices(true);
        initWindowLayoutAndTimers();
        SwingUtilities.invokeLater(() -> {
            appendSystem("Direct P2P LAN Mode active (no central server). Listening on TCP port "
                    + p2pTransport.getListenPort()
                    + ". Open 'LAN / P2P' to pick a discovered peer or connect by IP.");
            openP2pDialog();
        });
    }

    public ChatFrame(
            ChatClient client,
            String initialRoom,
            AccountStorage accountStorage,
            AccountStorage.UnlockedAccount unlocked) {
        super("E2EE Chat - " + client.getDisplayName());
        this.client = client;
        this.accountStorage = accountStorage;
        this.vaultKey = unlocked != null ? unlocked.vaultKey() : null;
        this.decoyMode = false;
        this.p2pOnlyMode = false;
        this.decoyVerifiedPeers = Map.of();
        this.session = unlocked != null
                ? new E2eeSession(unlocked)
                : new E2eeSession(client.getDisplayName());
        this.contactStore = unlocked != null
                ? new ContactStore(session.getUserId(), unlocked.contacts())
                : new ContactStore(session.getUserId());
        if (unlocked != null) {
            for (Map.Entry<String, List<AccountStorage.StoredMessage>> entry
                    : unlocked.roomHistories().entrySet()) {
                this.roomHistories.put(entry.getKey(), new ArrayList<>(entry.getValue()));
            }
            if (unlocked.receivedShares() != null) {
                this.receivedShares.addAll(unlocked.receivedShares());
            }
        }
        this.persistExecutor = accountStorage != null
                ? Executors.newSingleThreadExecutor(r -> {
                    Thread t = new Thread(r, "e2ee-vault-persist");
                    t.setDaemon(true);
                    return t;
                })
                : null;
        this.fileSendExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "e2ee-file-send");
            t.setDaemon(true);
            return t;
        });
        this.currentRoom = initialRoom == null ? "" : initialRoom.trim();
        if (!this.currentRoom.isEmpty()
                && !this.currentRoom.startsWith("dm:")
                && !this.currentRoom.startsWith("p2p:")) {
            this.joinedGroupRooms.add(this.currentRoom);
        }
        this.whiteboardPanel = new WhiteboardPanel(this::sendWhiteboardPayload);
        this.codePadPanel = new CodePadPanel(session.getUserId(), this::sendCodePadState);
        this.inspectorDialog = new ServerInspectorDialog(this);
        this.trafficPaddingSettings = loadInitialTrafficSettings(accountStorage, vaultKey);
        this.session.setTrafficPaddingEnabled(this.trafficPaddingSettings.paddingEnabled());
        this.trafficMonitorPanel = createTrafficMonitorPanel();
        this.trafficMonitorDialog = this.trafficMonitorPanel.createDialog(this);
        this.dummyTrafficScheduler = createDummyScheduler(
                this.trafficPaddingSettings.dummyEnabled(),
                this.trafficPaddingSettings.dummyIntervalMs());
        this.keyChangeBanner = createKeyChangeBanner();
        this.sidebarPanel = createSidebarPanel(accountStorage != null, true, true);
        this.p2pTransport = new P2PPeerTransport(session, 0);
        this.mailboxSyncClient = new MailboxSyncClient(
                client,
                session,
                this::persistMailboxItemBeforeAck,
                new MailboxClientListener(),
                true);

        startP2pServices(false);
        initWindowLayoutAndTimers();
        client.addListener(mailboxSyncClient);
        joinInitialRooms();
        client.connect();
    }

    private static AccountStorage.TrafficPaddingSettings loadInitialTrafficSettings(
            AccountStorage storage, SecretKey key) {
        if (storage == null || key == null) {
            return AccountStorage.TrafficPaddingSettings.defaults();
        }
        try {
            return storage.loadTrafficPaddingSettings(key);
        } catch (IOException | GeneralSecurityException e) {
            return AccountStorage.TrafficPaddingSettings.defaults();
        }
    }

    private TrafficMonitorPanel createTrafficMonitorPanel() {
        TrafficMonitorPanel panel = new TrafficMonitorPanel(
                this::openSettingsDialog,
                () -> {
                    if (trafficMonitorDialog != null) {
                        trafficMonitorDialog.setVisible(false);
                    }
                });
        panel.updatePaddingStatus(
                trafficPaddingSettings.paddingEnabled(),
                trafficPaddingSettings.dummyEnabled(),
                trafficPaddingSettings.dummyIntervalMs());
        return panel;
    }

    private DummyTrafficScheduler createDummyScheduler(boolean enabled, long intervalMs) {
        return new DummyTrafficScheduler(
                this::sendIdleDummyFrame,
                null,
                System::currentTimeMillis,
                intervalMs,
                !decoyMode && enabled,
                !decoyMode);
    }

    private void sendIdleDummyFrame() throws GeneralSecurityException, IOException {
        DummyTarget target = dummyTargetSnapshot;
        if (decoyMode || target == null || target.roomId().isEmpty()) {
            return;
        }
        if (!isRoomTransportConnected(target.roomId())) {
            return;
        }
        Envelope dummy = session.encryptDummy(target.roomId(), target.members());
        sendEnvelopeForRoom(target.roomId(), dummy);
    }

    private KeyChangeBanner createKeyChangeBanner() {
        return new KeyChangeBanner(new KeyChangeBanner.Actions() {
            @Override
            public void onAcceptNewKey(String peerId) {
                handleAcceptNewKey(peerId);
            }

            @Override
            public void onKeepOldKey(String peerId) {
                handleKeepOldKey(peerId);
            }

            @Override
            public void onVerifyPeer(String peerId) {
                openVerifyDialog(peerId);
            }
        });
    }

    private SidebarPanel createSidebarPanel(
            boolean contactsEnabled, boolean groupsEnabled, boolean p2pEnabled) {
        return new SidebarPanel(new SidebarPanel.Actions() {
            @Override
            public void onSelectRoom(String roomId) {
                selectRoom(roomId);
            }

            @Override
            public void onAddContact() {
                handleAddContact();
            }

            @Override
            public void onVerifyPeer(String username) {
                openVerifyDialog(username);
            }

            @Override
            public void onRemoveContact(String username) {
                handleRemoveContact(username);
            }

            @Override
            public void onJoinGroupRoom(String roomId) {
                handleJoinGroupRoom(roomId);
            }

            @Override
            public void onLeaveGroupRoom(String roomId) {
                handleLeaveGroupRoom(roomId);
            }

            @Override
            public void onOpenP2pDialog() {
                openP2pDialog();
            }

            @Override
            public void onDisconnectP2pPeer(String username) {
                if (p2pTransport != null) {
                    p2pTransport.disconnectPeer(username);
                }
            }
        }, contactsEnabled, groupsEnabled, p2pEnabled);
    }

    private void initWindowLayoutAndTimers() {
        setDefaultCloseOperation(JFrame.DISPOSE_ON_CLOSE);
        setMinimumSize(new Dimension(1120, 660));
        setPreferredSize(new Dimension(1240, 760));
        buildUi();
        applyTheme(ThemeManager.current());
        themeUnsub = ThemeManager.onThemeChanged(this::applyTheme);
        uiPrefsUnsub = ThemeManager.onUiPreferencesChanged(this::applyUiPreferences);
        ephemeralManager.bindSwingTimer((nowMs, expiredCount) -> {
            transcriptPane.updateEphemeralCountdowns(nowMs);
            if (expiredCount > 0) {
                transcriptPane.removeExpiredEphemeralMessages(nowMs);
            }
        });
        fileTimeoutTimer = new Timer(1000, e -> pruneExpiredFileTransfers());
        fileTimeoutTimer.start();
        fileTransferPanel.setCurrentRoom(this.currentRoom);
        renderHistoryForRoom(this.currentRoom);
        refreshAllUi();
        pack();
        setLocationRelativeTo(null);

        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                shutdownClientAndVault(accountStorage != null);
            }
        });
    }

    private void joinInitialRooms() {
        if (client == null) {
            return;
        }
        if (!currentRoom.isEmpty()) {
            try {
                client.joinRoom(currentRoom);
            } catch (IOException ignored) {
                // Will auto-join once connected.
            }
        }
        for (ContactStore.Contact contact : contactStore.listContacts()) {
            String dmRoom = ContactStore.getDmRoomId(session.getUserId(), contact.username());
            try {
                client.joinRoom(dmRoom);
            } catch (IOException ignored) {
                // Will auto-join once connected.
            }
        }
    }

    private void buildUi() {
        ambientRoot = new ModernUi.AmbientPanel(true);
        ambientRoot.setLayout(new BorderLayout(10, 10));
        ambientRoot.setBorder(BorderFactory.createEmptyBorder(10, 12, 12, 12));

        // Top section: E2EE security status + connection/room header + key change banner.
        topStack = new JPanel(new BorderLayout(0, 8));
        topStack.setOpaque(false);

        e2eeBannerCard = new ModernUi.ModernCardPanel(11, false);
        e2eeBannerCard.setLayout(new BorderLayout(8, 0));
        e2eeBannerCard.setBorder(BorderFactory.createEmptyBorder(6, 12, 6, 12));
        JPanel bannerLeft = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        bannerLeft.setOpaque(false);
        bannerLeft.add(new ModernUi.ShieldEmblem(18));
        e2eeBanner.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(12.5f));
        bannerLeft.add(e2eeBanner);
        e2eeBannerCard.add(bannerLeft, BorderLayout.CENTER);
        e2eeBannerCard.setVisible(ThemeManager.isShowE2eeBanner());
        topStack.add(e2eeBannerCard, BorderLayout.NORTH);

        ModernUi.ModernCardPanel headerBar = new ModernUi.ModernCardPanel(14, true);
        headerBar.setLayout(new BorderLayout(8, 0));
        headerBar.setBorder(BorderFactory.createEmptyBorder(7, 12, 7, 12));

        updateRoomHeaderLabel();
        roomLabel.setFont(DarkTheme.UI_FONT_BOLD);
        directP2pBadge.setVisible(false);
        mailboxBadge.setVisible(false);

        JPanel leftHeader = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        leftHeader.setOpaque(false);
        leftHeader.add(roomLabel);
        leftHeader.add(directP2pBadge);
        leftHeader.add(mailboxBadge);
        leftHeader.add(statusLabel);

        rightHeader = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
        rightHeader.setOpaque(false);

        ModernUi.ThemeSelector themeSelector = new ModernUi.ThemeSelector(true);
        themeSelector.setPreferredSize(new Dimension(142, 28));
        rightHeader.add(themeSelector);

        Insets headerBtnPad = new Insets(5, 10, 5, 10);
        ModernUi.styleMenuButton(menuButton, new Insets(5, 11, 5, 11), 9);
        buildHeaderMenuPopup();
        menuButton.addActionListener(e -> {
            if (headerMenuPopup.isVisible()) {
                headerMenuPopup.setVisible(false);
            } else {
                syncHeaderMenuToggles();
                Dimension pref = headerMenuPopup.getPreferredSize();
                int x = Math.min(0, menuButton.getWidth() - pref.width);
                headerMenuPopup.show(menuButton, x, menuButton.getHeight() + 4);
            }
        });
        rightHeader.add(menuButton);

        ModernUi.styleButton(p2pButton, DarkTheme.ButtonStyle.SECONDARY, headerBtnPad, 9);
        p2pButton.addActionListener(e -> openP2pDialog());
        ModernUi.styleButton(groupVaultButton, DarkTheme.ButtonStyle.SECONDARY, headerBtnPad, 9);
        groupVaultButton.addActionListener(e -> openGroupVaultDialog());
        ModernUi.styleButton(settingsButton, DarkTheme.ButtonStyle.SECONDARY, headerBtnPad, 9);
        settingsButton.addActionListener(e -> openSettingsDialog());
        ModernUi.styleButton(trafficMonitorBtn, DarkTheme.ButtonStyle.SECONDARY, headerBtnPad, 9);
        trafficMonitorBtn.addActionListener(e -> {
            trafficMonitorDialog.setVisible(true);
            trafficMonitorDialog.toFront();
        });
        ModernUi.styleButton(inspectorBtn, DarkTheme.ButtonStyle.SECONDARY, headerBtnPad, 9);
        inspectorBtn.addActionListener(e -> {
            inspectorDialog.setVisible(true);
            inspectorDialog.toFront();
        });
        disconnectBtn = new JButton(
                p2pOnlyMode
                        ? "Exit P2P"
                        : ((accountStorage != null || decoyMode) ? "Log Out" : "Disconnect"));
        ModernUi.styleButton(disconnectBtn, DarkTheme.ButtonStyle.DANGER, headerBtnPad, 9);
        disconnectBtn.addActionListener(e -> {
            shutdownClientAndVault(accountStorage != null && client != null);
            dispose();
            if (decoyMode || client == null) {
                new LoginFrame().setVisible(true);
            } else if (accountStorage != null) {
                String fallbackRoom = currentRoom.startsWith("dm:")
                        || currentRoom.startsWith("p2p:")
                        || currentRoom.isEmpty()
                        ? "general"
                        : currentRoom;
                new LoginFrame(
                        client.getHost(),
                        String.valueOf(client.getPort()),
                        fallbackRoom,
                        client.getTlsConfig().enabled())
                        .setVisible(true);
            } else {
                new ConnectFrame().setVisible(true);
            }
        });
        if (!decoyMode) {
            rightHeader.add(p2pButton);
        }
        rightHeader.add(groupVaultButton);
        rightHeader.add(settingsButton);
        if (!decoyMode) {
            rightHeader.add(trafficMonitorBtn);
        }
        rightHeader.add(inspectorBtn);
        rightHeader.add(disconnectBtn);
        applyUiPreferences();

        headerBar.add(leftHeader, BorderLayout.WEST);
        headerBar.add(rightHeader, BorderLayout.EAST);
        topStack.add(headerBar, BorderLayout.CENTER);
        topStack.add(keyChangeBanner, BorderLayout.SOUTH);
        ambientRoot.add(topStack, BorderLayout.NORTH);

        // Left: Contacts and Group Rooms sidebar.
        ambientRoot.add(sidebarPanel, BorderLayout.WEST);

        // Center: offline DM warning banner + per-conversation tabs (Chat, Whiteboard, Code Pad).
        JPanel centerPanel = new JPanel(new BorderLayout(0, 8));
        centerPanel.setOpaque(false);

        offlineBanner.setVisible(false);
        centerPanel.add(offlineBanner, BorderLayout.NORTH);

        JPanel chatTabPanel = new JPanel(new BorderLayout(0, 8));
        chatTabPanel.setOpaque(false);
        chatTabPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        transcriptPane.setTransparentBackdrop(true);
        transcriptScroll = new JScrollPane(transcriptPane);
        ModernUi.styleScrollPane(transcriptScroll, false);
        transcriptScroll.getViewport().setOpaque(false);
        chatTabPanel.add(transcriptScroll, BorderLayout.CENTER);

        // Floating Composer card: Send File (direct chats) + message composer + self-destruct timer.
        ModernUi.ModernCardPanel composerCard = new ModernUi.ModernCardPanel(14, true, true);
        composerCard.setLayout(new BorderLayout(10, 0));
        composerCard.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));

        messageArea.setLineWrap(true);
        messageArea.setWrapStyleWord(false);
        messageArea.setFont(DarkTheme.MONO_FONT);
        messageArea.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
        messageArea.addKeyListener(new KeyAdapter() {
            @Override
            public void keyPressed(KeyEvent e) {
                if (e.getKeyCode() == KeyEvent.VK_ENTER && !e.isShiftDown()) {
                    e.consume();
                    onSend();
                } else if (e.getKeyCode() == KeyEvent.VK_ENTER && e.isShiftDown()) {
                    e.consume();
                    messageArea.insert("\n", messageArea.getCaretPosition());
                }
            }
        });
        messageScroll = new JScrollPane(messageArea);
        ModernUi.styleScrollPane(messageScroll, true);
        composerCard.add(messageScroll, BorderLayout.CENTER);

        JPanel composerActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 4));
        composerActions.setOpaque(false);
        ModernUi.styleButton(sendFileButton, DarkTheme.ButtonStyle.SECONDARY, new Insets(6, 11, 6, 11), 9);
        sendFileButton.setToolTipText(
                "Send encrypted file (max 10 MB: png, jpg, gif, webp, pdf, java, py, txt) in online direct chats");
        sendFileButton.addActionListener(e -> onSendFile());
        timerLabel = new JLabel("Self-destruct:");
        timerLabel.setFont(DarkTheme.UI_FONT.deriveFont(12f));
        ModernUi.styleComboBox(timerCombo);
        timerCombo.setToolTipText("Auto-delete sent messages after timer expires");
        ModernUi.styleButton(sendButton, DarkTheme.ButtonStyle.PRIMARY, new Insets(6, 16, 6, 16), 9);
        sendButton.addActionListener(e -> onSend());
        composerActions.add(sendFileButton);
        composerActions.add(timerLabel);
        composerActions.add(timerCombo);
        composerActions.add(sendButton);
        composerCard.add(composerActions, BorderLayout.EAST);

        JPanel chatBottomStack = new JPanel(new BorderLayout(0, 8));
        chatBottomStack.setOpaque(false);
        chatBottomStack.add(fileTransferPanel, BorderLayout.NORTH);
        chatBottomStack.add(composerCard, BorderLayout.SOUTH);
        chatTabPanel.add(chatBottomStack, BorderLayout.SOUTH);

        ModernUi.styleTabbedPane(conversationTabs);
        conversationTabs.addTab("Chat", chatTabPanel);
        conversationTabs.addTab("Whiteboard", whiteboardPanel);
        conversationTabs.addTab("Code Pad", codePadPanel);
        centerPanel.add(conversationTabs, BorderLayout.CENTER);
        ambientRoot.add(centerPanel, BorderLayout.CENTER);

        // Right: room members list from PRESENCE control frames + Verify Peer action.
        ModernUi.ModernCardPanel sidePanel = new ModernUi.ModernCardPanel(14, false);
        sidePanel.setLayout(new BorderLayout(0, 8));
        sidePanel.setPreferredSize(new Dimension(222, 0));
        sidePanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        membersHeader = new JLabel("Room Members");
        membersHeader.setFont(DarkTheme.UI_FONT_BOLD);
        membersHeader.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
        sidePanel.add(membersHeader, BorderLayout.NORTH);

        membersList.setOpaque(false);
        membersList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        membersList.setCellRenderer(new MemberCellRenderer());
        membersList.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                updateVerifyButtonState();
            }
        });
        membersList.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2) {
                    String selected = membersList.getSelectedValue();
                    if (isVerifiablePeer(selected)) {
                        openVerifyDialog(selected);
                    }
                }
            }
        });
        membersScroll = new JScrollPane(membersList);
        ModernUi.styleScrollPane(membersScroll, false);
        membersScroll.getViewport().setOpaque(false);
        sidePanel.add(membersScroll, BorderLayout.CENTER);

        verifyPeerButton.setEnabled(false);
        ModernUi.styleButton(verifyPeerButton, DarkTheme.ButtonStyle.SECONDARY, new Insets(6, 12, 6, 12), 9);
        verifyPeerButton.addActionListener(e -> onVerifySelectedPeer());
        sidePanel.add(verifyPeerButton, BorderLayout.SOUTH);
        ambientRoot.add(sidePanel, BorderLayout.EAST);

        setContentPane(ambientRoot);
    }

    private void applyTheme(ThemePalette p) {
        if (ambientRoot != null) {
            ambientRoot.syncAnimationWithTheme();
        }
        roomLabel.setForeground(p.textPrimary);
        if (membersHeader != null) {
            membersHeader.setForeground(p.textPrimary);
        }
        if (timerLabel != null) {
            timerLabel.setForeground(p.textMuted);
        }
        ModernUi.styleComboBox(timerCombo);
        messageArea.setBackground(p.inputBg);
        messageArea.setForeground(p.textPrimary);
        messageArea.setCaretColor(p.textPrimary);
        messageArea.setSelectionColor(p.primaryStart);
        messageArea.setSelectedTextColor(p.selectionForeground());
        if (messageScroll != null) {
            ModernUi.styleScrollPane(messageScroll, true);
            messageScroll.getViewport().setBackground(p.inputBg);
        }
        membersList.setForeground(p.textPrimary);
        membersList.repaint();
        applyStatusForeground(p);
        if (offlineBanner.isVisible()) {
            offlineBanner.applyStyle();
        }
        if (headerMenuPopup != null) {
            headerMenuPopup.applyTheme();
        }
        if (mailboxBadge.isVisible()) {
            applyMailboxBadgeTone(mailboxTone);
        }
        updateE2eeBanner();
        repaint();
    }

    private void buildHeaderMenuPopup() {
        headerMenuPopup = new ModernUi.ModernPopupMenu();
        if (!decoyMode) {
            headerMenuPopup.addActionItem("LAN / P2P", this::openP2pDialog);
        }
        headerMenuPopup.addActionItem("Group Vault", this::openGroupVaultDialog);
        if (!decoyMode) {
            headerMenuPopup.addActionItem("Traffic Monitor", () -> {
                trafficMonitorDialog.setVisible(true);
                trafficMonitorDialog.toFront();
            });
        }
        headerMenuPopup.addActionItem("What Server Sees", () -> {
            inspectorDialog.setVisible(true);
            inspectorDialog.toFront();
        });
        headerMenuPopup.addActionItem("Settings", this::openSettingsDialog);
        headerMenuPopup.addDivider();
        menuShowToolbarCheckItem = headerMenuPopup.addToggleItem(
                "Show toolbar buttons on screen",
                !ThemeManager.isCompactToolbar(),
                checked -> ThemeManager.setCompactToolbar(!checked));
        menuShowE2eeCheckItem = headerMenuPopup.addToggleItem(
                "Show E2EE status bar",
                ThemeManager.isShowE2eeBanner(),
                ThemeManager::setShowE2eeBanner);
    }

    private void syncHeaderMenuToggles() {
        if (menuShowToolbarCheckItem != null) {
            menuShowToolbarCheckItem.setSelected(!ThemeManager.isCompactToolbar());
        }
        if (menuShowE2eeCheckItem != null) {
            menuShowE2eeCheckItem.setSelected(ThemeManager.isShowE2eeBanner());
        }
    }

    private void applyUiPreferences() {
        boolean compact = ThemeManager.isCompactToolbar();
        menuButton.setVisible(compact);
        p2pButton.setVisible(!compact && !decoyMode);
        groupVaultButton.setVisible(!compact);
        settingsButton.setVisible(!compact);
        trafficMonitorBtn.setVisible(!compact && !decoyMode);
        inspectorBtn.setVisible(!compact);
        if (e2eeBannerCard != null) {
            e2eeBannerCard.setVisible(ThemeManager.isShowE2eeBanner());
        }
        syncHeaderMenuToggles();
        if (rightHeader != null) {
            rightHeader.revalidate();
            rightHeader.repaint();
        }
        if (topStack != null) {
            topStack.revalidate();
            topStack.repaint();
        }
        if (ambientRoot != null) {
            ambientRoot.revalidate();
            ambientRoot.repaint();
        }
    }

    private void applyStatusForeground(ThemePalette p) {
        statusLabel.setForeground(switch (statusTone) {
            case ACCENT -> p.accentHighlight;
            case SUCCESS -> p.verifiedFg;
            case WARNING -> p.warningFg;
            case DANGER -> p.dangerFg;
            case MUTED -> p.textMuted;
        });
    }

    private void updateRoomHeaderLabel() {
        String userLabel = session.getDisplayName();
        if (currentRoom == null || currentRoom.isEmpty()) {
            directP2pBadge.setVisible(p2pOnlyMode);
            if (p2pOnlyMode && p2pTransport != null) {
                roomLabel.setText("User: " + userLabel
                        + "   |   LAN TCP Port: " + p2pTransport.getListenPort());
            } else {
                roomLabel.setText("User: " + userLabel + "   |   No room selected");
            }
            return;
        }
        String p2pPeer = Envelope.getP2pPeerFromRoomId(currentRoom, session.getUserId());
        if (p2pPeer != null) {
            directP2pBadge.setVisible(true);
            roomLabel.setText("User: " + userLabel + "   |   Direct P2P: " + p2pPeer);
            return;
        }
        directP2pBadge.setVisible(false);
        String dmPeer = ContactStore.getDmPeerFromRoomId(currentRoom, session.getUserId());
        if (dmPeer != null) {
            roomLabel.setText("User: " + userLabel + "   |   Direct chat: " + dmPeer);
        } else {
            roomLabel.setText("User: " + userLabel + "   |   Room: " + currentRoom);
        }
    }

    private void selectRoom(String roomId) {
        String target = roomId == null ? "" : roomId.trim();
        currentRoom = target;
        if (!target.isEmpty()) {
            unreadByRoom.remove(target);
            if (!target.startsWith("dm:")
                    && !target.startsWith("p2p:")
                    && !joinedGroupRooms.contains(target)) {
                joinedGroupRooms.add(target);
                if (client != null) {
                    try {
                        client.joinRoom(target);
                        if (client.isConnected()) {
                            sendHelloForRoom(target);
                        }
                    } catch (IOException ex) {
                        appendSystem("Failed to join room '" + target + "': " + ex.getMessage());
                    }
                }
            }
        }

        currentRoomMembers.clear();
        membersModel.clear();
        if (!target.isEmpty()) {
            List<String> present = presenceByRoom.getOrDefault(target, List.of());
            currentRoomMembers.addAll(present);
            for (String user : present) {
                membersModel.addElement(user);
            }
        }

        updateRoomHeaderLabel();
        fileTransferPanel.setCurrentRoom(target);
        transcriptPane.clearTranscript();
        if (target.isEmpty()) {
            appendSystem(p2pOnlyMode
                    ? "Open 'LAN / P2P' to discover a LAN peer or enter an IP:Port to start chatting."
                    : "Select a contact on the left or join a group room to start chatting.");
        } else {
            renderHistoryForRoom(target);
        }
        refreshAllUi();
    }

    private void handleAddContact() {
        if (decoyMode || client == null) {
            JOptionPane.showMessageDialog(
                    this,
                    "Unable to reach server (not connected).",
                    "Add Contact",
                    JOptionPane.ERROR_MESSAGE);
            return;
        }
        if (accountStorage == null) {
            return;
        }
        AuthClient.DirectoryKeys keys = AddContactDialog.prompt(
                this, client, session.getUserId(), contactStore);
        if (keys == null) {
            return;
        }
        try {
            ContactStore.Contact added = contactStore.addContact(
                    keys.username(),
                    keys.rsaPublicKeyB64(),
                    keys.ecdsaPublicKeyB64(),
                    System.currentTimeMillis());
            persistContacts();
            session.setContactDirectoryKeys(
                    added.username(), added.rsaPublicKeyB64(), added.ecdsaPublicKeyB64());

            String dmRoom = ContactStore.getDmRoomId(session.getUserId(), added.username());
            try {
                client.joinRoom(dmRoom);
                if (client.isConnected()) {
                    sendHelloForRoom(dmRoom);
                    if (mailboxSyncClient != null) {
                        mailboxSyncClient.sendReady();
                    }
                }
            } catch (IOException ex) {
                appendSystem("Failed to join direct chat '" + dmRoom + "': " + ex.getMessage());
            }
            selectRoom(dmRoom);
        } catch (IllegalArgumentException | IllegalStateException | GeneralSecurityException ex) {
            JOptionPane.showMessageDialog(
                    this, ex.getMessage(), "Add Contact Failed", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void handleRemoveContact(String username) {
        if ((accountStorage == null && !decoyMode) || username == null) {
            return;
        }
        int confirm = JOptionPane.showConfirmDialog(
                this,
                "Remove '" + username + "' from contacts and delete local direct-chat history?",
                "Remove Contact",
                JOptionPane.YES_NO_OPTION,
                JOptionPane.WARNING_MESSAGE);
        if (confirm != JOptionPane.YES_OPTION) {
            return;
        }
        String canonical = ContactStore.canonicalize(username);
        if (!contactStore.removeContact(canonical)) {
            return;
        }
        persistContacts();
        session.removeContactDirectoryKeys(canonical);

        String dmRoom = ContactStore.getDmRoomId(session.getUserId(), canonical);
        if (client != null) {
            try {
                client.leaveRoom(dmRoom);
            } catch (IOException ignored) {
                // Best-effort leave.
            }
        }
        session.clearRoomHelloState(dmRoom);
        ephemeralManager.wipeRoom(dmRoom);
        fileTransferPanel.removeRoom(dmRoom);
        whiteboardPanel.removeRoom(dmRoom);
        codePadPanel.removeRoom(dmRoom);
        roomHistories.remove(dmRoom);
        presenceByRoom.remove(dmRoom);
        unreadByRoom.remove(dmRoom);
        if (persistExecutor != null) {
            persistExecutor.execute(() -> {
                try {
                    accountStorage.deleteRoomHistory(dmRoom);
                } catch (IOException ignored) {
                    // Best-effort history delete.
                }
            });
        }

        if (dmRoom.equals(currentRoom)) {
            String fallback = !joinedGroupRooms.isEmpty()
                    ? joinedGroupRooms.iterator().next()
                    : (!contactStore.listContacts().isEmpty()
                            ? ContactStore.getDmRoomId(
                                    session.getUserId(), contactStore.listContacts().get(0).username())
                            : "");
            selectRoom(fallback);
        } else {
            refreshAllUi();
        }
    }

    private void handleJoinGroupRoom(String roomId) {
        if (!Envelope.isValidRoomId(roomId) || roomId.startsWith("dm:") || roomId.startsWith("p2p:")) {
            return;
        }
        if (client == null) {
            appendSystem("Unable to join room '" + roomId + "': offline.");
            return;
        }
        boolean alreadyJoined = joinedGroupRooms.contains(roomId);
        joinedGroupRooms.add(roomId);
        if (!alreadyJoined) {
            try {
                client.joinRoom(roomId);
                if (client.isConnected()) {
                    sendHelloForRoom(roomId);
                }
            } catch (IOException ex) {
                appendSystem("Failed to join room '" + roomId + "': " + ex.getMessage());
            }
        }
        selectRoom(roomId);
    }

    private void handleLeaveGroupRoom(String roomId) {
        if (roomId == null || !joinedGroupRooms.remove(roomId)) {
            return;
        }
        if (client != null) {
            try {
                client.leaveRoom(roomId);
            } catch (IOException ignored) {
                // Best-effort leave.
            }
        }
        session.clearRoomHelloState(roomId);
        ephemeralManager.wipeRoom(roomId);
        fileTransferPanel.removeRoom(roomId);
        whiteboardPanel.removeRoom(roomId);
        codePadPanel.removeRoom(roomId);
        presenceByRoom.remove(roomId);
        unreadByRoom.remove(roomId);

        if (roomId.equals(currentRoom)) {
            String fallback = !joinedGroupRooms.isEmpty()
                    ? joinedGroupRooms.iterator().next()
                    : (!contactStore.listContacts().isEmpty()
                            ? ContactStore.getDmRoomId(
                                    session.getUserId(), contactStore.listContacts().get(0).username())
                            : "");
            selectRoom(fallback);
        } else {
            refreshAllUi();
        }
    }

    private void onSend() {
        if (currentRoom == null || currentRoom.isEmpty()) {
            return;
        }
        String p2pPeer = Envelope.getP2pPeerFromRoomId(currentRoom, session.getUserId());
        String dmPeer = p2pPeer != null ? null : ContactStore.getDmPeerFromRoomId(currentRoom, session.getUserId());
        if (p2pPeer != null) {
            if (!isRoomTransportConnected(currentRoom)) {
                appendSystem("Cannot send: Direct P2P peer '" + p2pPeer + "' is disconnected.");
                return;
            }
        } else {
            if (client == null || !client.isConnected()) {
                appendSystem("Cannot send: offline.");
                return;
            }
        }
        String text = messageArea.getText();
        if (text == null || text.isBlank()) {
            return;
        }
        String trimmed = text.stripTrailing();
        Collection<String> targetMembers = dmPeer != null ? List.of(dmPeer) : currentRoomMembers;
        Map<String, PublicKey> recipients = session.resolveRecipientKeys(targetMembers);
        List<String> blockedInRoom = session.getBlockedPeersIn(targetMembers);
        if (recipients.isEmpty()) {
            if (!blockedInRoom.isEmpty()) {
                appendSystem("Cannot send encrypted message: peer(s) " + String.join(", ", blockedInRoom)
                        + " are BLOCKED due to key change. Resolve the security warning first.");
            } else {
                appendSystem("Cannot send encrypted message: waiting for at least one peer's hello keys in '"
                        + currentRoom + "'.");
            }
            return;
        }
        EphemeralMessageManager.TimerOption selectedTimer =
                (EphemeralMessageManager.TimerOption) timerCombo.getSelectedItem();
        long ttlMs = selectedTimer == null ? 0L : selectedTimer.durationMs();
        long nowMs = System.currentTimeMillis();
        long expiresAt = ttlMs > 0L ? nowMs + ttlMs : 0L;
        try {
            if (expiresAt > 0L) {
                byte[] utf8 = trimmed.getBytes(StandardCharsets.UTF_8);
                List<Envelope> envs = session.encryptTextFrames(
                        currentRoom, utf8, targetMembers, expiresAt);
                sendEnvelopesForRoom(currentRoom, envs);
                Envelope firstEnv = envs.get(0);
                messageArea.setText("");
                long renderNow = System.currentTimeMillis();
                EphemeralMessageManager.EphemeralEntry entry = ephemeralManager.addMessage(
                        currentRoom,
                        session.getUserId(),
                        true,
                        utf8,
                        firstEnv.getTs(),
                        firstEnv.getExpiresAt(),
                        renderNow);
                if (entry != null) {
                    transcriptPane.appendEphemeralChatMessage(entry, renderNow);
                }
            } else {
                List<Envelope> envs = session.encryptTextFrames(
                        currentRoom, trimmed, targetMembers, 0L);
                sendEnvelopesForRoom(currentRoom, envs);
                Envelope firstEnv = envs.get(0);
                messageArea.setText("");
                appendChat(firstEnv.getTs(), session.getDisplayName() + " (you)", true, trimmed);
                recordAndPersistMessage(currentRoom, new AccountStorage.StoredMessage(
                        session.getUserId(), trimmed, firstEnv.getTs(), true, 0L));
            }
            if (!blockedInRoom.isEmpty()) {
                appendSystem("Note: excluded blocked peer(s) from encryption: "
                        + String.join(", ", blockedInRoom));
            }
        } catch (GeneralSecurityException | IOException ex) {
            appendSystem("Encrypted send failed: " + ex.getMessage());
        }
    }

    private void sendHelloForRoom(String roomId) {
        if (client == null || roomId == null || roomId.isEmpty()) {
            return;
        }
        try {
            Envelope hello = session.createHello(roomId);
            client.sendEnvelope(hello);
            if (dummyTrafficScheduler != null) {
                dummyTrafficScheduler.recordRealTraffic();
            }
        } catch (GeneralSecurityException | IOException ex) {
            appendSystem("Failed to send hello in '" + roomId + "': " + ex.getMessage());
        }
    }

    private boolean isDmPeerOnline(String dmRoomId, String dmPeer) {
        if (client == null || !client.isConnected() || dmRoomId == null || dmPeer == null) {
            return false;
        }
        List<String> users = presenceByRoom.get(dmRoomId);
        return users != null && users.contains(dmPeer);
    }

    private static boolean isP2pRoom(String roomId) {
        return roomId != null && Envelope.parseP2pRoomId(roomId) != null;
    }

    private boolean isRoomTransportConnected(String roomId) {
        if (decoyMode || roomId == null || roomId.isEmpty()) {
            return false;
        }
        String p2pPeer = Envelope.getP2pPeerFromRoomId(roomId, session.getUserId());
        if (p2pPeer != null) {
            return p2pTransport != null && p2pTransport.isPeerConnected(p2pPeer);
        }
        return client != null && client.isConnected();
    }

    private void sendEnvelopesForRoom(String roomId, List<Envelope> envelopes) throws IOException {
        for (Envelope envelope : envelopes) {
            sendEnvelopeForRoom(roomId, envelope);
        }
        if (dummyTrafficScheduler != null && !envelopes.isEmpty()) {
            dummyTrafficScheduler.recordRealTraffic();
        }
    }

    private void sendEnvelopeForRoom(String roomId, Envelope envelope) throws IOException {
        String p2pPeer = Envelope.getP2pPeerFromRoomId(roomId, session.getUserId());
        if (p2pPeer != null) {
            if (p2pTransport == null) {
                throw new IOException("P2P transport is not initialized.");
            }
            p2pTransport.sendEnvelopeToPeer(p2pPeer, envelope);
            return;
        }
        if (client == null) {
            throw new IOException("Server client is not connected.");
        }
        client.sendEnvelope(envelope);
    }

    private void refreshAllUi() {
        refreshSecurityUi();
        refreshOfflineBannerAndComposer();
        refreshSidebar();
        updateDummyTargetSnapshot();
    }

    private void updateDummyTargetSnapshot() {
        if (decoyMode) {
            dummyTargetSnapshot = null;
            return;
        }
        if (currentRoom != null && !currentRoom.isEmpty() && isRoomTransportConnected(currentRoom)) {
            dummyTargetSnapshot = new DummyTarget(currentRoom, List.copyOf(currentRoomMembers));
            return;
        }
        if (client != null && client.isConnected()) {
            for (String roomId : joinedGroupRooms) {
                List<String> members = presenceByRoom.getOrDefault(roomId, List.of());
                dummyTargetSnapshot = new DummyTarget(roomId, List.copyOf(members));
                return;
            }
            for (ContactStore.Contact contact : contactStore.listContacts()) {
                String dmRoom = ContactStore.getDmRoomId(session.getUserId(), contact.username());
                List<String> members = presenceByRoom.getOrDefault(dmRoom, List.of());
                dummyTargetSnapshot = new DummyTarget(dmRoom, List.copyOf(members));
                return;
            }
        }
        if (p2pTransport != null) {
            List<P2PPeerTransport.PeerInfo> peers = p2pTransport.getConnectedPeers();
            if (!peers.isEmpty()) {
                P2PPeerTransport.PeerInfo first = peers.get(0);
                dummyTargetSnapshot = new DummyTarget(
                        first.p2pRoomId(), List.of(session.getUserId(), first.userId()));
                return;
            }
        }
        dummyTargetSnapshot = null;
    }

    private void refreshOfflineBannerAndComposer() {
        if (currentRoom == null || currentRoom.isEmpty()) {
            offlineBanner.setVisible(false);
            messageArea.setEnabled(false);
            timerCombo.setEnabled(false);
            sendButton.setEnabled(false);
            sendFileButton.setEnabled(false);
            whiteboardPanel.setRoomAndInteractive("", false);
            codePadPanel.setRoomAndInteractive("", false);
            return;
        }
        String p2pPeer = Envelope.getP2pPeerFromRoomId(currentRoom, session.getUserId());
        if (p2pPeer != null) {
            boolean connected = isRoomTransportConnected(currentRoom);
            if (!connected) {
                applyOfflineBannerStyle(false);
                offlineBanner.setBannerText("Direct P2P peer '" + p2pPeer
                        + "' is disconnected. Reconnect via LAN / P2P to send messages.");
                messageArea.setEnabled(false);
                timerCombo.setEnabled(false);
                sendButton.setEnabled(false);
                sendFileButton.setEnabled(false);
                whiteboardPanel.setRoomAndInteractive(currentRoom, false);
                codePadPanel.setRoomAndInteractive(currentRoom, false);
                revalidate();
                return;
            }
            offlineBanner.setVisible(false);
            messageArea.setEnabled(true);
            timerCombo.setEnabled(true);
            sendButton.setEnabled(true);
            sendFileButton.setEnabled(
                    !session.isPeerBlocked(p2pPeer) && session.getKeybook().contains(p2pPeer));
            whiteboardPanel.setRoomAndInteractive(currentRoom, true);
            codePadPanel.setRoomAndInteractive(currentRoom, true);
            revalidate();
            return;
        }
        String dmPeer = ContactStore.getDmPeerFromRoomId(currentRoom, session.getUserId());
        if (dmPeer != null) {
            boolean online = isDmPeerOnline(currentRoom, dmPeer);
            if (!online) {
                boolean connected = client != null && client.isConnected() && !decoyMode;
                boolean hasPinnedKey = session.getKeybook().contains(dmPeer);
                boolean blocked = session.isPeerBlocked(dmPeer);
                if (!connected) {
                    applyOfflineBannerStyle(false);
                    offlineBanner.setBannerText(decoyMode
                            ? dmPeer + " is offline."
                            : dmPeer + " is offline (you are disconnected from the server).");
                    setComposerEnabled(false, false, false);
                    revalidate();
                    return;
                }
                if (blocked) {
                    applyOfflineBannerStyle(true);
                    offlineBanner.setBannerText(dmPeer
                            + " is offline and BLOCKED due to a key change. Resolve the security warning above.");
                    setComposerEnabled(false, false, false);
                    revalidate();
                    return;
                }
                if (!hasPinnedKey) {
                    applyOfflineBannerStyle(false);
                    offlineBanner.setBannerText(dmPeer
                            + " is offline. Waiting for first online E2EE hello handshake before sending.");
                    setComposerEnabled(false, false, false);
                    revalidate();
                    return;
                }
                applyOfflineBannerStyle(false);
                offlineBanner.setBannerText("Offline Mailbox: " + dmPeer
                        + " is offline. Encrypted text, files, and vault shares will be queued (7-day expiry).");
                setComposerEnabled(true, true, false);
                revalidate();
                return;
            }
        }
        offlineBanner.setVisible(false);
        boolean canSend = client != null && client.isConnected() && !decoyMode;
        boolean canSendFile = canSend
                && dmPeer != null
                && !session.isPeerBlocked(dmPeer)
                && session.getKeybook().contains(dmPeer);
        setComposerEnabled(canSend, canSendFile, canSend);
        revalidate();
    }

    private void applyOfflineBannerStyle(boolean danger) {
        offlineBanner.applyStyle(danger);
        offlineBanner.setVisible(true);
    }

    private void setComposerEnabled(boolean canSendText, boolean canSendFile, boolean canCollab) {
        messageArea.setEnabled(canSendText);
        timerCombo.setEnabled(canSendText);
        sendButton.setEnabled(canSendText);
        sendFileButton.setEnabled(canSendFile);
        whiteboardPanel.setRoomAndInteractive(currentRoom, canCollab);
        codePadPanel.setRoomAndInteractive(currentRoom, canCollab);
    }

    private void refreshSidebar() {
        List<SidebarPanel.ContactEntry> contactEntries = new ArrayList<>();
        for (ContactStore.Contact contact : contactStore.listContacts()) {
            String peer = contact.username();
            String dmRoom = ContactStore.getDmRoomId(session.getUserId(), peer);
            boolean online = isDmPeerOnline(dmRoom, peer);
            int unread = unreadByRoom.getOrDefault(dmRoom, 0);
            boolean pinned = session.getKeybook().contains(peer);
            boolean verified = decoyMode
                    ? Boolean.TRUE.equals(decoyVerifiedPeers.get(peer))
                    : session.isPeerVerified(peer);
            boolean blocked = session.isPeerBlocked(peer);
            contactEntries.add(new SidebarPanel.ContactEntry(
                    peer, dmRoom, online, unread, pinned, verified, blocked));
        }

        Set<String> allP2pRooms = new LinkedHashSet<>(p2pPeersByRoom.keySet());
        for (String roomId : roomHistories.keySet()) {
            if (isP2pRoom(roomId)) {
                allP2pRooms.add(roomId);
            }
        }
        List<SidebarPanel.P2pPeerEntry> p2pEntries = new ArrayList<>();
        for (String p2pRoom : allP2pRooms) {
            String peer = Envelope.getP2pPeerFromRoomId(p2pRoom, session.getUserId());
            if (peer == null) {
                continue;
            }
            boolean connected = p2pTransport != null && p2pTransport.isPeerConnected(peer);
            int unread = unreadByRoom.getOrDefault(p2pRoom, 0);
            boolean pinned = session.getKeybook().contains(peer);
            boolean verified = session.isPeerVerified(peer);
            boolean blocked = session.isPeerBlocked(peer);
            p2pEntries.add(new SidebarPanel.P2pPeerEntry(
                    peer, p2pRoom, connected, unread, pinned, verified, blocked));
        }

        Set<String> allGroups = new LinkedHashSet<>(joinedGroupRooms);
        for (String roomId : roomHistories.keySet()) {
            if (!roomId.startsWith("dm:") && !roomId.startsWith("p2p:")) {
                allGroups.add(roomId);
            }
        }
        List<SidebarPanel.GroupRoomEntry> groupEntries = new ArrayList<>();
        for (String roomId : allGroups) {
            groupEntries.add(new SidebarPanel.GroupRoomEntry(
                    roomId,
                    unreadByRoom.getOrDefault(roomId, 0),
                    joinedGroupRooms.contains(roomId)));
        }

        sidebarPanel.updateState(contactEntries, p2pEntries, groupEntries, currentRoom);
    }

    private void refreshSecurityUi() {
        updateE2eeBanner();
        refreshKeyChangeBanner();
        updateVerifyButtonState();
        membersList.repaint();
    }

    private void updateE2eeBanner() {
        int pinnedInRoom = session.resolveRecipientKeys(currentRoomMembers).size();
        int blockedInRoom = session.getBlockedPeersIn(currentRoomMembers).size();
        int verifiedInRoom = 0;
        for (String member : currentRoomMembers) {
            if (!member.equals(session.getUserId()) && session.isPeerVerified(member)) {
                verifiedInRoom++;
            }
        }
        String prefix = isP2pRoom(currentRoom)
                ? "Direct P2P E2EE Active (No Server - RSA-2048 OAEP + AES-256-GCM + ECDSA P-256)"
                : "E2EE Active (RSA-2048 OAEP + AES-256-GCM + ECDSA P-256)";
        StringBuilder sb = new StringBuilder(prefix + "   |   Room peers: ");
        sb.append(pinnedInRoom).append(" pinned, ").append(verifiedInRoom).append(" verified");
        ThemePalette p = ThemeManager.current();
        if (blockedInRoom > 0) {
            sb.append(", ").append(blockedInRoom).append(" BLOCKED");
            e2eeBanner.setForeground(p.dangerFg);
        } else if (pinnedInRoom > 0 && verifiedInRoom == pinnedInRoom) {
            e2eeBanner.setForeground(p.verifiedFg);
        } else {
            e2eeBanner.setForeground(p.accentHighlight);
        }
        e2eeBanner.setText(sb.toString());
    }

    private void refreshKeyChangeBanner() {
        List<KeyChangeBanner.AlertEntry> alerts = new ArrayList<>();
        for (Keybook.PendingKeyChange pending : session.getKeybook().getPendingKeyChanges().values()) {
            Fingerprint oldFp = session.getPeerFingerprint(pending.userId());
            Fingerprint newFp = session.getPendingNewFingerprint(pending.userId());
            alerts.add(new KeyChangeBanner.AlertEntry(
                    pending.userId(), pending.displayName(), oldFp, newFp));
        }
        keyChangeBanner.setAlerts(alerts);
        revalidate();
    }

    private boolean isVerifiablePeer(String peerId) {
        return peerId != null
                && !peerId.equals(session.getUserId())
                && (session.getKeybook().contains(peerId) || session.isPeerBlocked(peerId));
    }

    private void updateVerifyButtonState() {
        String selected = membersList.getSelectedValue();
        if (isVerifiablePeer(selected)) {
            verifyPeerButton.setEnabled(true);
            verifyPeerButton.setText("Verify " + selected);
            return;
        }
        String fallback = findFirstVerifiablePeer();
        verifyPeerButton.setEnabled(fallback != null);
        verifyPeerButton.setText(fallback != null ? "Verify Peer..." : "Verify Peer");
    }

    private String findFirstVerifiablePeer() {
        for (String member : currentRoomMembers) {
            if (isVerifiablePeer(member)) {
                return member;
            }
        }
        return null;
    }

    private void onVerifySelectedPeer() {
        String target = membersList.getSelectedValue();
        if (!isVerifiablePeer(target)) {
            target = findFirstVerifiablePeer();
        }
        if (target != null) {
            openVerifyDialog(target);
        }
    }

    private void openVerifyDialog(String peerId) {
        Keybook.PeerKeys peer = session.getKeybook().getPeer(peerId);
        if (peer == null && !session.isPeerBlocked(peerId)) {
            return;
        }
        String displayName = peer != null ? peer.displayName() : peerId;
        Fingerprint currentFp = session.getPeerFingerprint(peerId);
        Fingerprint pendingNewFp = session.getPendingNewFingerprint(peerId);
        boolean verified = session.isPeerVerified(peerId);
        boolean blocked = session.isPeerBlocked(peerId);

        VerifyPeerDialog dialog = new VerifyPeerDialog(
                this,
                peerId,
                displayName,
                currentFp,
                pendingNewFp,
                verified,
                blocked,
                new VerifyPeerDialog.Actions() {
                    @Override
                    public void onMarkVerified(String id) {
                        if (session.markPeerVerified(id)) {
                            appendSystem("Verified safety fingerprint for '" + id + "'.");
                            persistTrustState();
                            refreshAllUi();
                        }
                    }

                    @Override
                    public void onAcceptNewKey(String id) {
                        handleAcceptNewKey(id);
                    }

                    @Override
                    public void onKeepOldKey(String id) {
                        handleKeepOldKey(id);
                    }
                });
        dialog.setVisible(true);
    }

    private void handleAcceptNewKey(String peerId) {
        if (session.acceptKeyChange(peerId)) {
            appendSystem("Accepted new public keys for '" + peerId + "' (verified badge reset).");
            persistTrustState();
            refreshAllUi();
            if (client != null && client.isConnected()) {
                for (Map.Entry<String, List<String>> entry : presenceByRoom.entrySet()) {
                    if (entry.getValue().contains(peerId)) {
                        sendHelloForRoom(entry.getKey());
                    }
                }
            }
            if (p2pTransport != null && p2pTransport.isPeerConnected(peerId)) {
                try {
                    p2pTransport.sendHelloToPeer(
                            peerId, Envelope.getP2pRoomId(session.getUserId(), peerId));
                } catch (GeneralSecurityException | IOException ex) {
                    appendSystem("Failed to resend P2P hello to '" + peerId + "': " + ex.getMessage());
                }
            }
            triggerMailboxReadyIfConnected();
        }
    }

    private void handleKeepOldKey(String peerId) {
        if (session.keepOldKey(peerId)) {
            appendSystem("Kept old trusted public keys for '" + peerId + "'; peer unblocked.");
            persistTrustState();
            refreshAllUi();
            triggerMailboxReadyIfConnected();
        }
    }

    private void triggerMailboxReadyIfConnected() {
        if (mailboxSyncClient != null && client != null && client.isConnected()) {
            try {
                mailboxSyncClient.sendReady();
            } catch (IOException ignored) {
                // Best-effort re-sync.
            }
        }
    }

    @Override
    public void onConnected() {
        SwingUtilities.invokeLater(() -> {
            statusTone = StatusTone.ACCENT;
            statusLabel.setText("Connected");
            applyStatusForeground(ThemeManager.current());
            appendSystem("Connected to " + client.getHost() + ":" + client.getPort()
                    + " (loaded RSA-2048 & ECDSA P-256 keys)");
            for (String roomId : client.getJoinedRooms()) {
                sendHelloForRoom(roomId);
            }
            refreshAllUi();
        });
    }

    @Override
    public void onDisconnected(String reason) {
        SwingUtilities.invokeLater(() -> {
            statusTone = StatusTone.DANGER;
            statusLabel.setText("Disconnected");
            applyStatusForeground(ThemeManager.current());
            presenceByRoom.clear();
            currentRoomMembers.clear();
            membersModel.clear();
            appendSystem("Disconnected: " + reason);
            refreshAllUi();
        });
    }

    @Override
    public void onReconnecting(int attempt, long delayMs) {
        SwingUtilities.invokeLater(() -> {
            statusTone = StatusTone.WARNING;
            statusLabel.setText("Reconnecting in " + (delayMs / 1000) + "s (attempt " + attempt + ")...");
            applyStatusForeground(ThemeManager.current());
            appendSystem("Reconnecting (attempt " + attempt + ") in " + delayMs + " ms...");
        });
    }

    @Override
    public void onControl(Control control) {
        SwingUtilities.invokeLater(() -> {
            String op = control.getOp();
            if (Control.OP_PRESENCE.equals(op)) {
                String roomId = control.get("roomId");
                if (roomId == null) {
                    return;
                }
                List<String> prevUsers = presenceByRoom.getOrDefault(roomId, List.of());
                List<String> users = control.getPresenceUsers();
                presenceByRoom.put(roomId, List.copyOf(users));

                for (String prev : prevUsers) {
                    if (!users.contains(prev)) {
                        session.clearPeerHelloState(roomId, prev);
                    }
                }
                if (prevUsers.contains(session.getUserId())) {
                    boolean newPeerArrived = users.stream()
                            .anyMatch(u -> !u.equals(session.getUserId()) && !prevUsers.contains(u));
                    if (newPeerArrived) {
                        sendHelloForRoom(roomId);
                    }
                }

                if (currentRoom.equals(roomId)) {
                    currentRoomMembers.clear();
                    currentRoomMembers.addAll(users);
                    membersModel.clear();
                    for (String user : users) {
                        membersModel.addElement(user);
                    }
                    appendSystem("Presence [" + roomId + "]: " + String.join(", ", users));
                }
                refreshAllUi();
            } else if (Control.OP_ERROR.equals(op)) {
                String reason = control.get("reason");
                String roomId = control.get("roomId");
                if ("replaced".equals(reason)) {
                    statusTone = StatusTone.DANGER;
                    statusLabel.setText("Replaced by new login");
                    applyStatusForeground(ThemeManager.current());
                    appendSystem("SESSION REPLACED: Another connection logged into this account.");
                    refreshOfflineBannerAndComposer();
                } else if ("mailbox-full".equals(reason)) {
                    showMailboxBadge("Mailbox Full", MailboxTone.DANGER);
                    appendSystem("Offline mailbox full for "
                            + (roomId != null ? roomId : "recipient")
                            + " (limit: 200 envelopes / 2 MiB per recipient, 100 per sender).");
                } else {
                    appendSystem("Server error (" + reason + (roomId != null ? " in " + roomId : "") + ")");
                }
            }
        });
    }

    @Override
    public void onEnvelope(Envelope envelope, byte[] rawPayload) {
        SwingUtilities.invokeLater(() -> {
            inspectorDialog.recordFrame("IN ", envelope, rawPayload.length);
            trafficMonitorPanel.recordFrame("IN", envelope, rawPayload.length);
            E2eeSession.IncomingResult result = session.processIncoming(envelope);
            handleIncomingResult(envelope, result, false);
        });
    }

    private void handleIncomingResult(
            Envelope envelope, E2eeSession.IncomingResult result, boolean isP2p) {
        if (result instanceof E2eeSession.PeerPinned pinned) {
            String targetRoom = isP2p
                    ? Envelope.getP2pRoomId(session.getUserId(), pinned.userId())
                    : pinned.roomId();
            if (currentRoom.equals(targetRoom)) {
                currentRoomMembers.add(pinned.userId());
                if (!membersModel.contains(pinned.userId())) {
                    membersModel.addElement(pinned.userId());
                }
                appendSystem("Pinned E2EE public keys for '" + pinned.userId() + "'");
            }
            persistTrustState();
            persistReplayCache();
            refreshAllUi();
            if (!isP2p && pinned.shouldReplyHello()) {
                sendHelloForRoom(pinned.roomId());
            }
        } else if (result instanceof E2eeSession.PeerAlreadyPinned existing) {
            String targetRoom = isP2p
                    ? Envelope.getP2pRoomId(session.getUserId(), existing.userId())
                    : existing.roomId();
            if (currentRoom.equals(targetRoom)) {
                currentRoomMembers.add(existing.userId());
            }
            persistReplayCache();
            refreshAllUi();
            if (!isP2p && existing.shouldReplyHello()) {
                sendHelloForRoom(existing.roomId());
            }
        } else if (result instanceof E2eeSession.KeyChanged changed) {
            persistReplayCache();
            refreshAllUi();
            appendSystem("SECURITY WARNING: '" + changed.event().userId()
                    + "' in '" + changed.roomId()
                    + "' announced keys that do not match trusted/directory keys! Peer is now BLOCKED.");
        } else if (result instanceof E2eeSession.TextMessage msg) {
            AccountStorage.StoredMessage stored = applyTextMessageOnEdt(msg);
            if (stored != null) {
                recordAndPersistMessage(msg.roomId(), stored);
            }
            persistReplayCache();
        } else if (result instanceof E2eeSession.KeyShareMessage shareMsg) {
            boolean addedShare = applyKeyShareOnEdt(shareMsg);
            if (addedShare) {
                persistReceivedShares();
            }
            persistReplayCache();
        } else if (result instanceof E2eeSession.FileChunkMessage fc) {
            applyFileChunkOnEdt(fc);
            persistReplayCache();
        } else if (result instanceof E2eeSession.WhiteboardMessage wb) {
            whiteboardPanel.receivePayload(wb.roomId(), wb.from(), wb.payload());
            persistReplayCache();
        } else if (result instanceof E2eeSession.CodePadMessage cp) {
            codePadPanel.receiveState(cp.roomId(), cp.from(), cp.state());
            persistReplayCache();
        } else if (result instanceof E2eeSession.DummyDropped
                || result instanceof E2eeSession.FragmentBuffered) {
            // Valid dummy frames are silently dropped after ECDSA verification; partial fragments
            // stay buffered until all parts arrive.
        } else if (result instanceof E2eeSession.Dropped dropped) {
            if (currentRoom.equals(dropped.roomId())) {
                appendSystem("Dropped " + envelope.getType() + " from '" + dropped.from()
                        + "' (" + dropped.reason() + ")");
            }
        }
    }

    private AccountStorage.StoredMessage applyTextMessageOnEdt(E2eeSession.TextMessage msg) {
        if (msg.expiresAt() > 0L) {
            long nowMs = System.currentTimeMillis();
            byte[] utf8 = msg.text().getBytes(StandardCharsets.UTF_8);
            EphemeralMessageManager.EphemeralEntry entry = ephemeralManager.addMessage(
                    msg.roomId(),
                    msg.from(),
                    false,
                    utf8,
                    msg.ts(),
                    msg.expiresAt(),
                    nowMs);
            if (entry != null) {
                if (currentRoom.equals(msg.roomId())) {
                    transcriptPane.appendEphemeralChatMessage(entry, nowMs);
                } else {
                    unreadByRoom.merge(msg.roomId(), 1, Integer::sum);
                    refreshSidebar();
                }
            }
            return null;
        }
        AccountStorage.StoredMessage stored = new AccountStorage.StoredMessage(
                msg.from(), msg.text(), msg.ts(), false, 0L);
        if (currentRoom.equals(msg.roomId())) {
            appendChat(msg.ts(), msg.from(), false, msg.text());
        } else {
            unreadByRoom.merge(msg.roomId(), 1, Integer::sum);
            refreshSidebar();
        }
        return stored;
    }

    private boolean applyKeyShareOnEdt(E2eeSession.KeyShareMessage shareMsg) {
        GroupVault.KeySharePayload p = shareMsg.payload();
        boolean duplicate = receivedShares.stream().anyMatch(existing ->
                existing.vaultId().equals(p.vaultId())
                        && existing.shareIndex() == p.shareIndex()
                        && existing.from().equals(shareMsg.from()));
        if (!duplicate) {
            String id = p.vaultId() + ":" + p.shareIndex() + ":" + shareMsg.from()
                    + ":" + shareMsg.ts();
            receivedShares.add(new AccountStorage.ReceivedShare(
                    id,
                    p.vaultId(),
                    p.shareIndex(),
                    p.threshold(),
                    p.total(),
                    shareMsg.from(),
                    p.share(),
                    shareMsg.ts()));
        }
        if (currentRoom.equals(shareMsg.roomId())) {
            appendSystem("Received Group Vault share " + p.shareIndex() + "/" + p.total()
                    + " (threshold " + p.threshold() + ") for vault " + p.vaultId()
                    + " from '" + shareMsg.from() + "'. Open Group Vault to view or unlock.");
        } else {
            unreadByRoom.merge(shareMsg.roomId(), 1, Integer::sum);
            refreshSidebar();
        }
        if (groupVaultDialog != null && groupVaultDialog.isDisplayable()) {
            groupVaultDialog.refreshReceivedShares();
        }
        return !duplicate;
    }

    private void applyFileChunkOnEdt(E2eeSession.FileChunkMessage fc) {
        FileTransferManager.IngestResult ingest =
                fileTransferManager.ingestChunk(fc.roomId(), fc.from(), fc.chunk());
        switch (ingest.status()) {
            case PROGRESS -> fileTransferPanel.updateIncomingProgress(
                    ingest.key(),
                    fc.roomId(),
                    fc.from(),
                    ingest.fileName(),
                    ingest.receivedChunks(),
                    ingest.totalChunks(),
                    ingest.receivedBytes());
            case COMPLETE -> {
                fileTransferPanel.completeIncoming(
                        ingest.key(),
                        fc.roomId(),
                        fc.from(),
                        ingest.fileName(),
                        ingest.totalChunks(),
                        ingest.fileBytes());
                if (currentRoom.equals(fc.roomId())) {
                    appendSystem("Received encrypted file '" + ingest.fileName()
                            + "' (" + FileTransferProtocol.formatSize(ingest.receivedBytes())
                            + ") from '" + fc.from() + "' (SHA-256 verified). Click Save... below.");
                } else {
                    unreadByRoom.merge(fc.roomId(), 1, Integer::sum);
                    refreshSidebar();
                }
            }
            case HASH_MISMATCH -> {
                fileTransferPanel.failTransfer(
                        ingest.key(), fc.roomId(), fc.from(), ingest.fileName(), ingest.message());
                appendSystem("SECURITY WARNING: " + ingest.message()
                        + " (" + ingest.fileName() + " from '" + fc.from() + "')");
            }
            case DISCARDED -> {
                fileTransferPanel.failTransfer(
                        ingest.key(), fc.roomId(), fc.from(), ingest.fileName(), ingest.message());
                if (currentRoom.equals(fc.roomId())) {
                    appendSystem("Discarded file transfer from '" + fc.from()
                            + "': " + ingest.message());
                }
            }
            case DUPLICATE -> {
                // Duplicate chunk ignored; existing progress stays unchanged.
            }
        }
    }

    /**
     * Persists a decrypted offline mailbox item to the local encrypted vault on {@link #persistExecutor}
     * BEFORE returning {@code true}, guaranteeing that {@code MAILBOX_ACK} is only sent after disk save.
     */
    private boolean persistMailboxItemBeforeAck(
            MailboxSyncClient.PendingItemMeta meta,
            Envelope envelope,
            E2eeSession.IncomingResult result) throws Exception {
        if (decoyMode || shuttingDown) {
            return false;
        }
        CompletableFuture<Boolean> savedFuture = new CompletableFuture<>();
        pendingMailboxSaves.add(savedFuture);
        try {
            SwingUtilities.invokeLater(() -> {
                if (shuttingDown) {
                    savedFuture.complete(false);
                    return;
                }
                try {
                    String historyRoomToSave = null;
                    List<AccountStorage.StoredMessage> historySnapshot = null;
                    List<AccountStorage.ReceivedShare> sharesSnapshot = null;

                    if (result instanceof E2eeSession.TextMessage msg) {
                        AccountStorage.StoredMessage stored = applyTextMessageOnEdt(msg);
                        if (stored != null) {
                            List<AccountStorage.StoredMessage> list =
                                    roomHistories.computeIfAbsent(msg.roomId(), k -> new ArrayList<>());
                            list.add(stored);
                            if (list.size() > AccountStorage.MAX_HISTORY_PER_ROOM) {
                                list.remove(0);
                            }
                            historyRoomToSave = msg.roomId();
                            historySnapshot = List.copyOf(list);
                        }
                    } else if (result instanceof E2eeSession.KeyShareMessage shareMsg) {
                        if (applyKeyShareOnEdt(shareMsg)) {
                            sharesSnapshot = List.copyOf(receivedShares);
                        }
                    } else if (result instanceof E2eeSession.FileChunkMessage fc) {
                        applyFileChunkOnEdt(fc);
                    }

                    if (accountStorage == null || vaultKey == null) {
                        savedFuture.complete(true);
                        return;
                    }
                    if (persistExecutor == null || persistExecutor.isShutdown()) {
                        savedFuture.complete(false);
                        return;
                    }
                    final String roomToSave = historyRoomToSave;
                    final List<AccountStorage.StoredMessage> histSnap = historySnapshot;
                    final List<AccountStorage.ReceivedShare> shareSnap = sharesSnapshot;
                    final List<byte[]> replaySnap = session.getReplayCache().exportSignatures();
                    persistExecutor.execute(() -> {
                        try {
                            if (roomToSave != null && histSnap != null) {
                                accountStorage.saveRoomHistory(vaultKey, roomToSave, histSnap);
                            }
                            if (shareSnap != null) {
                                accountStorage.saveReceivedShares(vaultKey, shareSnap);
                            }
                            accountStorage.saveReplayCache(vaultKey, replaySnap);
                            savedFuture.complete(true);
                        } catch (Exception ex) {
                            savedFuture.completeExceptionally(ex);
                        }
                    });
                } catch (Exception ex) {
                    savedFuture.completeExceptionally(ex);
                }
            });
            return Boolean.TRUE.equals(savedFuture.get());
        } finally {
            pendingMailboxSaves.remove(savedFuture);
        }
    }

    private void showMailboxBadge(String text, MailboxTone tone) {
        this.mailboxTone = tone;
        mailboxBadge.setText(text);
        applyMailboxBadgeTone(tone);
        mailboxBadge.setVisible(true);
        revalidate();
    }

    private void applyMailboxBadgeTone(MailboxTone tone) {
        ModernUi.PillBadge.Tone pillTone = switch (tone) {
            case SUCCESS -> ModernUi.PillBadge.Tone.SUCCESS;
            case WARNING -> ModernUi.PillBadge.Tone.WARNING;
            case DANGER -> ModernUi.PillBadge.Tone.DANGER;
            case ACCENT -> ModernUi.PillBadge.Tone.ACCENT;
        };
        mailboxBadge.setTone(pillTone);
    }

    private final class MailboxClientListener implements MailboxSyncClient.Listener {
        @Override
        public void onConnected() {
            ChatFrame.this.onConnected();
        }

        @Override
        public void onDisconnected(String reason) {
            ChatFrame.this.onDisconnected(reason);
        }

        @Override
        public void onReconnecting(int attempt, long delayMs) {
            ChatFrame.this.onReconnecting(attempt, delayMs);
        }

        @Override
        public void onControl(Control control) {
            ChatFrame.this.onControl(control);
        }

        @Override
        public void onLiveEnvelope(Envelope envelope, byte[] rawPayload) {
            ChatFrame.this.onEnvelope(envelope, rawPayload);
        }

        @Override
        public void onEnvelopeSent(Envelope envelope, byte[] rawPayload) {
            ChatFrame.this.onEnvelopeSent(envelope, rawPayload);
        }

        @Override
        public void onError(String message) {
            ChatFrame.this.onError(message);
        }

        @Override
        public void onMailboxRawEnvelope(
                MailboxSyncClient.PendingItemMeta meta, Envelope envelope, byte[] rawPayload) {
            SwingUtilities.invokeLater(() -> {
                inspectorDialog.recordFrame("MBX", envelope, rawPayload.length);
                trafficMonitorPanel.recordFrame("MBX<", envelope, rawPayload.length);
            });
        }

        @Override
        public void onMailboxQueued(
                String roomId, String recipient, String type, long expiresAtMs) {
            SwingUtilities.invokeLater(() -> showMailboxBadge(
                    "Mailbox: Queued for " + recipient,
                    MailboxTone.WARNING));
        }

        @Override
        public void onMailboxSyncCompleted(int deliveredCount) {
            if (deliveredCount > 0) {
                SwingUtilities.invokeLater(() -> {
                    showMailboxBadge(
                            "Mailbox: Synced " + deliveredCount,
                            MailboxTone.SUCCESS);
                    appendSystem("Offline mailbox sync complete: processed "
                            + deliveredCount + " queued envelope(s).");
                });
            }
        }

        @Override
        public void onMailboxItemDeferred(
                MailboxSyncClient.PendingItemMeta meta, String reason) {
            SwingUtilities.invokeLater(() -> appendSystem(
                    "Offline mailbox item from '" + meta.from() + "' deferred (" + reason + ")."));
        }
    }

    @Override
    public void onEnvelopeSent(Envelope envelope, byte[] rawPayload) {
        SwingUtilities.invokeLater(() -> {
            inspectorDialog.recordFrame("OUT", envelope, rawPayload.length);
            trafficMonitorPanel.recordFrame("OUT", envelope, rawPayload.length);
        });
    }

    @Override
    public void onError(String message) {
        SwingUtilities.invokeLater(() -> appendSystem("Error: " + message));
    }

    private void appendChat(long ts, String sender, boolean own, String text) {
        transcriptPane.appendChatMessage(ts, sender, own, text);
    }

    private void appendSystem(String text) {
        transcriptPane.appendSystem(text);
    }

    private void renderHistoryForRoom(String roomId) {
        if (roomId == null || roomId.isEmpty()) {
            return;
        }
        List<AccountStorage.StoredMessage> history = roomHistories.get(roomId);
        if (history != null && !history.isEmpty()) {
            appendSystem("Restored " + history.size() + " encrypted message(s) from local vault:");
            for (AccountStorage.StoredMessage msg : history) {
                String label = msg.own() ? msg.from() + " (you)" : msg.from();
                appendChat(msg.ts(), label, msg.own(), msg.text());
            }
        }
        long nowMs = System.currentTimeMillis();
        ephemeralManager.pruneExpired(nowMs);
        for (EphemeralMessageManager.EphemeralEntry entry : ephemeralManager.getMessages(roomId)) {
            transcriptPane.appendEphemeralChatMessage(entry, nowMs);
        }
    }

    private void recordAndPersistMessage(String roomId, AccountStorage.StoredMessage msg) {
        if (msg.expiresAt() != 0L) {
            return;
        }
        List<AccountStorage.StoredMessage> list =
                roomHistories.computeIfAbsent(roomId, k -> new ArrayList<>());
        list.add(msg);
        if (list.size() > AccountStorage.MAX_HISTORY_PER_ROOM) {
            list.remove(0);
        }
        if (accountStorage == null || vaultKey == null) {
            return;
        }
        List<AccountStorage.StoredMessage> snapshot = List.copyOf(list);
        persistExecutor.execute(() -> {
            try {
                accountStorage.saveRoomHistory(vaultKey, roomId, snapshot);
            } catch (IOException | GeneralSecurityException ignored) {
                // Best-effort vault persistence.
            }
        });
    }

    private void persistContacts() {
        if (accountStorage == null || vaultKey == null) {
            return;
        }
        List<ContactStore.Contact> snapshot = contactStore.listContacts();
        persistExecutor.execute(() -> {
            try {
                accountStorage.saveContacts(vaultKey, snapshot);
            } catch (IOException | GeneralSecurityException ignored) {
                // Best-effort vault persistence.
            }
        });
    }

    private void persistTrustState() {
        if (accountStorage == null || vaultKey == null) {
            return;
        }
        List<Keybook.PeerKeys> peers = new ArrayList<>(session.getKeybook().snapshotPeers().values());
        Map<String, String> verified = session.getKeybook().exportVerifiedFingerprints();
        persistExecutor.execute(() -> {
            try {
                accountStorage.savePinnedPeers(vaultKey, peers);
                accountStorage.saveVerifiedFingerprints(vaultKey, verified);
            } catch (IOException | GeneralSecurityException ignored) {
                // Best-effort vault persistence.
            }
        });
    }

    private void openSettingsDialog() {
        boolean duressAllowed = accountStorage != null && !decoyMode;
        SettingsDialog.DuressSaver duressSaver = (cur, dur) -> {
            if (!duressAllowed) {
                throw new IllegalStateException("Duress password requires an account vault.");
            }
            accountStorage.saveDuressPassword(cur, dur);
        };
        SettingsDialog dialog = new SettingsDialog(
                this,
                session.getUserId(),
                duressSaver,
                duressAllowed,
                trafficPaddingSettings,
                this::applyTrafficPaddingSettings);
        dialog.setVisible(true);
    }

    private void applyTrafficPaddingSettings(AccountStorage.TrafficPaddingSettings updated) {
        this.trafficPaddingSettings = updated;
        session.setTrafficPaddingEnabled(updated.paddingEnabled());
        if (dummyTrafficScheduler != null) {
            dummyTrafficScheduler.setIntervalMs(updated.dummyIntervalMs());
            dummyTrafficScheduler.setEnabled(!decoyMode && updated.dummyEnabled());
        }
        trafficMonitorPanel.updatePaddingStatus(
                updated.paddingEnabled(),
                !decoyMode && updated.dummyEnabled(),
                updated.dummyIntervalMs());
        if (accountStorage != null && vaultKey != null && persistExecutor != null && !decoyMode) {
            persistExecutor.execute(() -> {
                try {
                    accountStorage.saveTrafficPaddingSettings(vaultKey, updated);
                } catch (IOException | GeneralSecurityException ignored) {
                    // Best-effort settings persistence.
                }
            });
        }
    }

    private void openGroupVaultDialog() {
        if (groupVaultDialog != null && groupVaultDialog.isDisplayable()) {
            groupVaultDialog.refreshReceivedShares();
            groupVaultDialog.setVisible(true);
            groupVaultDialog.toFront();
            return;
        }
        groupVaultDialog = new GroupVaultDialog(
                this,
                new GroupVaultDialog.Actions() {
                    @Override
                    public List<GroupVaultDialog.EligibleRecipient> getEligibleRecipients() {
                        return collectEligibleVaultRecipients();
                    }

                    @Override
                    public List<String> sendShares(
                            String vaultId,
                            int threshold,
                            int total,
                            List<GroupVaultDialog.ShareAssignment> assignments)
                            throws GeneralSecurityException, IOException {
                        return sendVaultShares(vaultId, threshold, total, assignments);
                    }
                },
                () -> List.copyOf(receivedShares));
        groupVaultDialog.setVisible(true);
    }

    private List<GroupVaultDialog.EligibleRecipient> collectEligibleVaultRecipients() {
        if (decoyMode) {
            return List.of();
        }
        Map<String, GroupVaultDialog.EligibleRecipient> byUser = new LinkedHashMap<>();
        if (p2pTransport != null) {
            for (P2PPeerTransport.PeerInfo peer : p2pTransport.getConnectedPeers()) {
                if (session.getKeybook().contains(peer.userId())
                        && !session.isPeerBlocked(peer.userId())) {
                    byUser.put(peer.userId(),
                            new GroupVaultDialog.EligibleRecipient(peer.userId(), peer.p2pRoomId()));
                }
            }
        }
        if (client != null && client.isConnected()) {
            for (ContactStore.Contact contact : contactStore.listContacts()) {
                String peer = contact.username();
                String dmRoom = ContactStore.getDmRoomId(session.getUserId(), peer);
                if (session.getKeybook().contains(peer)
                        && !session.isPeerBlocked(peer)) {
                    byUser.putIfAbsent(peer, new GroupVaultDialog.EligibleRecipient(peer, dmRoom));
                }
            }
            if (currentRoom != null && !currentRoom.isEmpty() && !isP2pRoom(currentRoom)) {
                for (String member : currentRoomMembers) {
                    if (!member.equals(session.getUserId())
                            && !byUser.containsKey(member)
                            && session.getKeybook().contains(member)
                            && !session.isPeerBlocked(member)) {
                        byUser.put(member, new GroupVaultDialog.EligibleRecipient(member, currentRoom));
                    }
                }
            }
        }
        return List.copyOf(byUser.values());
    }

    private List<String> sendVaultShares(
            String vaultId,
            int threshold,
            int total,
            List<GroupVaultDialog.ShareAssignment> assignments)
            throws GeneralSecurityException, IOException {
        if (decoyMode) {
            return List.of();
        }
        List<String> sent = new ArrayList<>();
        for (GroupVaultDialog.ShareAssignment assignment : assignments) {
            if (!isRoomTransportConnected(assignment.roomId())) {
                continue;
            }
            GroupVault.KeySharePayload payload = new GroupVault.KeySharePayload(
                    vaultId, assignment.shareIndex(), threshold, total, assignment.share());
            List<Envelope> envs = session.encryptKeyShareFrames(
                    assignment.roomId(), assignment.recipientUsername(), payload);
            sendEnvelopesForRoom(assignment.roomId(), envs);
            sent.add(assignment.recipientUsername());
        }
        return sent;
    }

    private void persistReceivedShares() {
        if (accountStorage == null || vaultKey == null) {
            return;
        }
        List<AccountStorage.ReceivedShare> snapshot = List.copyOf(receivedShares);
        persistExecutor.execute(() -> {
            try {
                accountStorage.saveReceivedShares(vaultKey, snapshot);
            } catch (IOException | GeneralSecurityException ignored) {
                // Best-effort vault persistence.
            }
        });
    }

    private void persistReplayCache() {
        if (accountStorage == null || vaultKey == null) {
            return;
        }
        List<byte[]> sigs = session.getReplayCache().exportSignatures();
        persistExecutor.execute(() -> {
            try {
                accountStorage.saveReplayCache(vaultKey, sigs);
            } catch (IOException | GeneralSecurityException ignored) {
                // Best-effort vault persistence.
            }
        });
    }

    private void onSendFile() {
        if (decoyMode || currentRoom == null) {
            return;
        }
        String targetRoom = currentRoom;
        String p2pPeer = Envelope.getP2pPeerFromRoomId(targetRoom, session.getUserId());
        String dmPeer = p2pPeer != null
                ? p2pPeer
                : ContactStore.getDmPeerFromRoomId(targetRoom, session.getUserId());
        if (dmPeer == null) {
            appendSystem("Encrypted file sharing is only available in direct chats.");
            return;
        }
        if (p2pPeer != null) {
            if (!isRoomTransportConnected(targetRoom)) {
                appendSystem("Cannot send file: Direct P2P peer '" + dmPeer + "' is disconnected.");
                return;
            }
        } else {
            if (client == null || !client.isConnected()) {
                return;
            }
        }
        if (session.isPeerBlocked(dmPeer)) {
            appendSystem("Cannot send file: '" + dmPeer + "' is BLOCKED due to key change.");
            return;
        }
        if (!session.getKeybook().contains(dmPeer)) {
            appendSystem("Cannot send file: waiting for '" + dmPeer + "' hello keys.");
            return;
        }

        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Send Encrypted File to " + dmPeer);
        chooser.setFileFilter(new FileNameExtensionFilter(
                "Allowed files (png, jpg, gif, webp, pdf, java, py, txt)",
                "png", "jpg", "jpeg", "gif", "webp", "pdf", "java", "py", "txt"));
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION || chooser.getSelectedFile() == null) {
            return;
        }
        File selected = chooser.getSelectedFile();
        FileTransferProtocol.FileValidation validation =
                FileTransferProtocol.validateFileMetadata(selected.getName(), selected.length());
        if (!validation.valid()) {
            JOptionPane.showMessageDialog(
                    this, validation.error(), "Cannot Send File", JOptionPane.ERROR_MESSAGE);
            return;
        }

        fileSendExecutor.execute(() -> {
            String uiKey = null;
            String fileName = validation.fileName();
            try {
                FileTransferManager.PreparedTransfer prepared =
                        FileTransferManager.prepareOutgoing(selected.toPath());
                fileName = prepared.fileName();
                uiKey = "out:" + targetRoom + ":" + prepared.fileId();
                String key = uiKey;
                int totalChunks = prepared.chunks().size();
                long totalBytes = prepared.sizeBytes();
                SwingUtilities.invokeLater(() -> fileTransferPanel.startOutgoing(
                        key, targetRoom, dmPeer, prepared.fileName(), totalChunks, totalBytes));

                long sentBytes = 0L;
                for (int i = 0; i < totalChunks; i++) {
                    if (!isRoomTransportConnected(targetRoom) || Thread.currentThread().isInterrupted()) {
                        throw new IOException("Disconnected during file transfer");
                    }
                    FileTransferProtocol.FileChunk chunk = prepared.chunks().get(i);
                    List<Envelope> envs = session.encryptFileChunkFrames(targetRoom, dmPeer, chunk);
                    sendEnvelopesForRoom(targetRoom, envs);
                    sentBytes += chunk.data().length;
                    int sentCount = i + 1;
                    long bytesSnapshot = sentBytes;
                    SwingUtilities.invokeLater(() ->
                            fileTransferPanel.updateOutgoingProgress(key, sentCount, bytesSnapshot));
                }
                SwingUtilities.invokeLater(() -> {
                    fileTransferPanel.completeOutgoing(key, totalBytes);
                    appendSystem("Sent encrypted file '" + prepared.fileName() + "' ("
                            + FileTransferProtocol.formatSize(totalBytes) + ") to '" + dmPeer + "'.");
                });
            } catch (Exception ex) {
                String finalKey = uiKey != null ? uiKey : "out:" + System.nanoTime();
                String finalName = fileName;
                SwingUtilities.invokeLater(() -> {
                    fileTransferPanel.failTransfer(
                            finalKey, targetRoom, dmPeer, finalName, "Failed: " + ex.getMessage());
                    appendSystem("Encrypted file send failed: " + ex.getMessage());
                });
            }
        });
    }

    private void pruneExpiredFileTransfers() {
        List<FileTransferManager.ExpiredTransfer> expired = fileTransferManager.pruneExpired();
        for (FileTransferManager.ExpiredTransfer notice : expired) {
            fileTransferPanel.failTransfer(
                    notice.key(),
                    notice.roomId(),
                    notice.from(),
                    notice.fileName(),
                    "Timed out after 60 s");
            if (currentRoom.equals(notice.roomId())) {
                appendSystem("File transfer '" + notice.fileName() + "' from '" + notice.from()
                        + "' timed out after 60 s and was discarded.");
            }
        }
    }

    private void sendWhiteboardPayload(String roomId, WhiteboardCodec.Payload payload) {
        if (decoyMode || roomId == null || roomId.isEmpty() || !isRoomTransportConnected(roomId)) {
            return;
        }
        Collection<String> members = resolveRoomMembers(roomId);
        if (session.resolveRecipientKeys(members).isEmpty()) {
            return;
        }
        try {
            List<Envelope> envs = session.encryptWhiteboardFrames(roomId, payload, members);
            sendEnvelopesForRoom(roomId, envs);
        } catch (GeneralSecurityException | IOException ex) {
            appendSystem("Whiteboard sync failed: " + ex.getMessage());
        }
    }

    private void sendCodePadState(String roomId, CodePadCodec.CodePadState state) {
        if (decoyMode || roomId == null || roomId.isEmpty() || !isRoomTransportConnected(roomId)) {
            return;
        }
        Collection<String> members = resolveRoomMembers(roomId);
        if (session.resolveRecipientKeys(members).isEmpty()) {
            return;
        }
        try {
            List<Envelope> envs = session.encryptCodePadFrames(roomId, state, members);
            sendEnvelopesForRoom(roomId, envs);
        } catch (GeneralSecurityException | IOException ex) {
            appendSystem("Code pad sync failed: " + ex.getMessage());
        }
    }

    private Collection<String> resolveRoomMembers(String roomId) {
        List<String> present = presenceByRoom.get(roomId);
        if (present != null) {
            return present;
        }
        return roomId.equals(currentRoom) ? currentRoomMembers : List.of();
    }

    private void startP2pServices(boolean startDiscoveryNow) {
        if (p2pTransport == null) {
            return;
        }
        p2pTransport.addListener(new P2pEventsHandler());
        try {
            p2pTransport.start();
            if (startDiscoveryNow) {
                ensureLanDiscoveryStarted();
            }
        } catch (IOException ex) {
            SwingUtilities.invokeLater(() -> appendSystem("Failed to start P2P listener: " + ex.getMessage()));
        }
    }

    private void ensureLanDiscoveryStarted() {
        if (decoyMode || p2pTransport == null || !p2pTransport.isRunning()) {
            return;
        }
        if (lanDiscovery == null) {
            lanDiscovery = new LanDiscovery(
                    session.getUserId(),
                    session.getDisplayName(),
                    session.getRsaKeyPair(),
                    session.getEcdsaKeyPair(),
                    p2pTransport.getListenPort());
        }
        if (!lanDiscovery.isRunning()) {
            lanDiscovery.start();
        }
    }

    private void openP2pDialog() {
        if (decoyMode || p2pTransport == null) {
            return;
        }
        ensureLanDiscoveryStarted();
        if (p2pDialog != null && p2pDialog.isDisplayable()) {
            p2pDialog.refreshLocalInfo();
            p2pDialog.refreshLists();
            p2pDialog.setVisible(true);
            p2pDialog.toFront();
            return;
        }
        p2pDialog = new P2PConnectDialog(
                this,
                p2pTransport,
                lanDiscovery,
                roomId -> SwingUtilities.invokeLater(() -> selectRoom(roomId)));
        p2pDialog.setVisible(true);
    }

    private final class P2pEventsHandler implements P2PPeerTransport.Listener {
        @Override
        public void onPeerConnected(P2PPeerTransport.PeerInfo peer) {
            SwingUtilities.invokeLater(() -> {
                p2pPeersByRoom.put(peer.p2pRoomId(), peer);
                presenceByRoom.put(peer.p2pRoomId(), List.of(session.getUserId(), peer.userId()));
                if (currentRoom.equals(peer.p2pRoomId()) || currentRoom.isEmpty()) {
                    selectRoom(peer.p2pRoomId());
                    appendSystem("Direct P2P connection established with '" + peer.userId()
                            + "' (" + peer.remoteHost() + ":" + peer.remotePort()
                            + ") — bypassing central server.");
                } else {
                    refreshAllUi();
                }
            });
        }

        @Override
        public void onPeerDisconnected(P2PPeerTransport.PeerInfo peer, String reason) {
            SwingUtilities.invokeLater(() -> {
                presenceByRoom.remove(peer.p2pRoomId());
                if (currentRoom.equals(peer.p2pRoomId())) {
                    currentRoomMembers.clear();
                    membersModel.clear();
                    appendSystem("Direct P2P peer '" + peer.userId() + "' disconnected: " + reason);
                }
                refreshAllUi();
            });
        }

        @Override
        public void onEnvelope(
                P2PPeerTransport.PeerInfo peer,
                Envelope envelope,
                byte[] rawPayload,
                E2eeSession.IncomingResult result) {
            SwingUtilities.invokeLater(() -> {
                inspectorDialog.recordFrame("P2P", envelope, rawPayload.length);
                trafficMonitorPanel.recordFrame("P2P<", envelope, rawPayload.length);
                handleIncomingResult(envelope, result, true);
            });
        }

        @Override
        public void onEnvelopeSent(
                P2PPeerTransport.PeerInfo peer, Envelope envelope, byte[] rawPayload) {
            SwingUtilities.invokeLater(() -> {
                inspectorDialog.recordFrame("P2P>", envelope, rawPayload.length);
                trafficMonitorPanel.recordFrame("P2P>", envelope, rawPayload.length);
            });
        }

        @Override
        public void onError(String message) {
            SwingUtilities.invokeLater(() -> appendSystem("P2P error: " + message));
        }
    }

    private void shutdownClientAndVault(boolean logout) {
        shuttingDown = true;
        if (themeUnsub != null) {
            themeUnsub.run();
            themeUnsub = null;
        }
        if (uiPrefsUnsub != null) {
            uiPrefsUnsub.run();
            uiPrefsUnsub = null;
        }
        for (CompletableFuture<Boolean> pendingSave : pendingMailboxSaves) {
            pendingSave.complete(false);
        }
        pendingMailboxSaves.clear();
        if (mailboxSyncClient != null) {
            mailboxSyncClient.close();
        }
        if (dummyTrafficScheduler != null) {
            dummyTrafficScheduler.close();
        }
        ephemeralManager.stopSwingTimer();
        ephemeralManager.wipeAll();
        if (fileTimeoutTimer != null) {
            fileTimeoutTimer.stop();
        }
        fileTransferManager.clear();
        fileTransferPanel.clearAll();
        whiteboardPanel.disposeResources();
        codePadPanel.disposeResources();
        inspectorDialog.dispose();
        if (trafficMonitorDialog != null) {
            trafficMonitorDialog.dispose();
        }
        if (groupVaultDialog != null) {
            groupVaultDialog.dispose();
        }
        if (p2pDialog != null) {
            p2pDialog.dispose();
        }
        if (lanDiscovery != null) {
            lanDiscovery.close();
        }
        if (p2pTransport != null) {
            p2pTransport.close();
        }
        if (client != null) {
            if (logout) {
                client.logoutAndDisconnect();
            } else {
                client.disconnect();
            }
        }
        if (fileSendExecutor != null) {
            fileSendExecutor.shutdownNow();
        }
        if (persistExecutor != null) {
            persistExecutor.shutdown();
        }
    }

    private final class MemberCellRenderer extends JPanel
            implements javax.swing.ListCellRenderer<String> {

        private static final long serialVersionUID = 1L;
        private final ModernUi.AvatarBadge avatar = new ModernUi.AvatarBadge("?", 22, false, false);
        private final JLabel nameLabel = new JLabel();

        MemberCellRenderer() {
            setLayout(new BorderLayout(7, 0));
            setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
            setOpaque(true);
            add(avatar, BorderLayout.WEST);
            nameLabel.setFont(DarkTheme.UI_FONT);
            add(nameLabel, BorderLayout.CENTER);
        }

        @Override
        public Component getListCellRendererComponent(
                JList<? extends String> list, String value, int index, boolean isSelected, boolean cellHasFocus) {
            ThemePalette p = ThemeManager.current();
            String userId = value == null ? "" : value;
            avatar.setState(userId, false, false);

            setBackground(isSelected ? p.primaryStart : p.surfaceBg);

            if (userId.equals(session.getUserId())) {
                nameLabel.setText(userId + " (you)");
                nameLabel.setForeground(isSelected ? p.btnPrimaryFg : p.textMuted);
            } else if (session.isPeerBlocked(userId)) {
                nameLabel.setText(userId + " [BLOCKED]");
                nameLabel.setForeground(isSelected ? p.btnPrimaryFg : p.dangerFg);
            } else if (session.isPeerVerified(userId)) {
                nameLabel.setText(userId + " [Verified]");
                nameLabel.setForeground(isSelected ? p.btnPrimaryFg : p.verifiedFg);
            } else if (session.getKeybook().contains(userId)) {
                nameLabel.setText(userId + " [Unverified]");
                nameLabel.setForeground(isSelected ? p.btnPrimaryFg : p.textPrimary);
            } else {
                nameLabel.setText(userId + " [Pending]");
                nameLabel.setForeground(isSelected ? p.btnPrimaryFg : p.textMuted);
            }
            return this;
        }
    }
}

