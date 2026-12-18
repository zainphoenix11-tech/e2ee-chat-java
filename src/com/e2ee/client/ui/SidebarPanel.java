package com.e2ee.client.ui;

import com.e2ee.client.store.ContactStore;
import com.e2ee.common.Envelope;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextField;
import java.awt.BasicStroke;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.RenderingHints;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.geom.RoundRectangle2D;
import java.util.List;

/**
 * Left conversation sidebar showing encrypted contacts (avatar badges with breathing online rings,
 * unread pills, Verified/Key-changed badges, Verify and Remove buttons), P2P LAN peers, and group
 * rooms.
 */
public final class SidebarPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    public record ContactEntry(
            String username,
            String dmRoomId,
            boolean online,
            int unreadCount,
            boolean pinned,
            boolean verified,
            boolean blocked) {
    }

    public record GroupRoomEntry(
            String roomId,
            int unreadCount,
            boolean joined) {
    }

    public record P2pPeerEntry(
            String username,
            String p2pRoomId,
            boolean connected,
            int unreadCount,
            boolean pinned,
            boolean verified,
            boolean blocked) {
    }

    public interface Actions {
        void onSelectRoom(String roomId);

        void onAddContact();

        void onVerifyPeer(String username);

        void onRemoveContact(String username);

        void onJoinGroupRoom(String roomId);

        void onLeaveGroupRoom(String roomId);

        default void onOpenP2pDialog() {
        }

        default void onDisconnectP2pPeer(String username) {
        }
    }

    private final Actions actions;
    private final boolean contactsEnabled;
    private final boolean groupsEnabled;
    private final boolean p2pEnabled;

    private final JLabel contactsHeader = new JLabel("Contacts (0/" + ContactStore.MAX_CONTACTS + ")");
    private final JButton addContactBtn = new JButton("+ Add");
    private final JPanel contactsListPanel = new JPanel();
    private JScrollPane contactsScroll;

    private final JLabel p2pHeader = new JLabel("Direct P2P (LAN)");
    private final JButton lanBtn = new JButton("Connect / LAN");
    private final JPanel p2pListPanel = new JPanel();
    private JScrollPane p2pScroll;

    private final JLabel groupsHeader = new JLabel("Group Rooms");
    private final JTextField groupRoomField = new JTextField();
    private final JLabel groupErrorLabel = new JLabel(" ");
    private final JPanel groupListPanel = new JPanel();
    private JScrollPane groupsScroll;

    private List<ContactEntry> lastContacts = List.of();
    private List<P2pPeerEntry> lastP2pPeers = List.of();
    private List<GroupRoomEntry> lastGroupRooms = List.of();
    private String lastSelectedRoomId = "";
    private Runnable themeUnsub;

    public SidebarPanel(Actions actions, boolean contactsEnabled) {
        this(actions, contactsEnabled, true, true);
    }

    public SidebarPanel(
            Actions actions, boolean contactsEnabled, boolean groupsEnabled, boolean p2pEnabled) {
        this.actions = actions;
        this.contactsEnabled = contactsEnabled;
        this.groupsEnabled = groupsEnabled;
        this.p2pEnabled = p2pEnabled;
        setPreferredSize(new Dimension(296, 0));
        setMinimumSize(new Dimension(260, 0));
        setOpaque(false);
        setLayout(new BorderLayout());
        buildUi();
        applyTheme(ThemeManager.current());
    }

    @Override
    public void addNotify() {
        super.addNotify();
        if (themeUnsub == null) {
            themeUnsub = ThemeManager.onThemeChanged(this::applyTheme);
        }
    }

    @Override
    public void removeNotify() {
        if (themeUnsub != null) {
            themeUnsub.run();
            themeUnsub = null;
        }
        super.removeNotify();
    }

    private void buildUi() {
        JPanel contactsSection = buildContactsSection();
        JPanel p2pSection = buildP2pSection();
        JPanel groupsSection = buildGroupsSection();

        if (!contactsEnabled && !groupsEnabled && p2pEnabled) {
            add(p2pSection, BorderLayout.CENTER);
            return;
        }
        if (!contactsEnabled && !p2pEnabled) {
            add(groupsSection, BorderLayout.CENTER);
            return;
        }
        if (!contactsEnabled) {
            JSplitPane split = createSplit(p2pSection, groupsSection, 0.45);
            add(split, BorderLayout.CENTER);
            return;
        }
        if (!p2pEnabled) {
            JSplitPane split = createSplit(contactsSection, groupsSection, 0.62);
            add(split, BorderLayout.CENTER);
            return;
        }

        JSplitPane lowerSplit = createSplit(p2pSection, groupsSection, 0.45);
        JSplitPane mainSplit = createSplit(contactsSection, lowerSplit, 0.48);
        add(mainSplit, BorderLayout.CENTER);
    }

    private static JSplitPane createSplit(Component top, Component bottom, double weight) {
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, bottom);
        split.setResizeWeight(weight);
        split.setDividerSize(6);
        split.setBorder(null);
        split.setOpaque(false);
        return split;
    }

    private JPanel buildContactsSection() {
        ModernUi.ModernCardPanel section = new ModernUi.ModernCardPanel(14, false);
        section.setLayout(new BorderLayout(0, 6));
        section.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel header = new JPanel(new BorderLayout(6, 0));
        header.setOpaque(false);
        contactsHeader.setFont(DarkTheme.UI_FONT_BOLD);
        ModernUi.styleButton(addContactBtn, DarkTheme.ButtonStyle.PRIMARY, new Insets(4, 10, 4, 10), 8);
        addContactBtn.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11.5f));
        addContactBtn.addActionListener(e -> actions.onAddContact());
        header.add(contactsHeader, BorderLayout.WEST);
        header.add(addContactBtn, BorderLayout.EAST);
        section.add(header, BorderLayout.NORTH);

        contactsListPanel.setLayout(new BoxLayout(contactsListPanel, BoxLayout.Y_AXIS));
        contactsListPanel.setOpaque(false);
        contactsScroll = new JScrollPane(contactsListPanel);
        ModernUi.styleScrollPane(contactsScroll, false);
        contactsScroll.getViewport().setOpaque(false);
        section.add(contactsScroll, BorderLayout.CENTER);
        return section;
    }

    private JPanel buildP2pSection() {
        ModernUi.ModernCardPanel section = new ModernUi.ModernCardPanel(14, false);
        section.setLayout(new BorderLayout(0, 6));
        section.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel header = new JPanel(new BorderLayout(6, 0));
        header.setOpaque(false);
        p2pHeader.setFont(DarkTheme.UI_FONT_BOLD);
        ModernUi.styleButton(lanBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(4, 9, 4, 9), 8);
        lanBtn.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11.5f));
        lanBtn.addActionListener(e -> actions.onOpenP2pDialog());
        header.add(p2pHeader, BorderLayout.WEST);
        header.add(lanBtn, BorderLayout.EAST);
        section.add(header, BorderLayout.NORTH);

        p2pListPanel.setLayout(new BoxLayout(p2pListPanel, BoxLayout.Y_AXIS));
        p2pListPanel.setOpaque(false);
        p2pScroll = new JScrollPane(p2pListPanel);
        ModernUi.styleScrollPane(p2pScroll, false);
        p2pScroll.getViewport().setOpaque(false);
        section.add(p2pScroll, BorderLayout.CENTER);
        return section;
    }

    private JPanel buildGroupsSection() {
        ModernUi.ModernCardPanel section = new ModernUi.ModernCardPanel(14, false);
        section.setLayout(new BorderLayout(0, 6));
        section.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel top = new JPanel(new BorderLayout(0, 6));
        top.setOpaque(false);
        groupsHeader.setFont(DarkTheme.UI_FONT_BOLD);
        top.add(groupsHeader, BorderLayout.NORTH);

        JPanel joinRow = new JPanel(new BorderLayout(6, 0));
        joinRow.setOpaque(false);
        ModernUi.styleTextInput(groupRoomField, new Insets(4, 8, 4, 8), 8);
        groupRoomField.setToolTipText("Enter group room name (cannot start with dm:)");
        groupRoomField.addActionListener(e -> submitGroupJoin());
        JButton joinBtn = new JButton("Join");
        ModernUi.styleButton(joinBtn, DarkTheme.ButtonStyle.PRIMARY, new Insets(4, 11, 4, 11), 8);
        joinBtn.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11.5f));
        joinBtn.addActionListener(e -> submitGroupJoin());
        joinRow.add(groupRoomField, BorderLayout.CENTER);
        joinRow.add(joinBtn, BorderLayout.EAST);
        top.add(joinRow, BorderLayout.CENTER);

        groupErrorLabel.setFont(DarkTheme.UI_FONT.deriveFont(11f));
        top.add(groupErrorLabel, BorderLayout.SOUTH);
        section.add(top, BorderLayout.NORTH);

        groupListPanel.setLayout(new BoxLayout(groupListPanel, BoxLayout.Y_AXIS));
        groupListPanel.setOpaque(false);
        groupsScroll = new JScrollPane(groupListPanel);
        ModernUi.styleScrollPane(groupsScroll, false);
        groupsScroll.getViewport().setOpaque(false);
        section.add(groupsScroll, BorderLayout.CENTER);
        return section;
    }

    private void applyTheme(ThemePalette p) {
        contactsHeader.setForeground(p.textPrimary);
        p2pHeader.setForeground(p.textPrimary);
        groupsHeader.setForeground(p.textPrimary);
        groupErrorLabel.setForeground(p.dangerFg);
        ModernUi.styleTextInput(groupRoomField, new Insets(4, 8, 4, 8), 8);
        updateState(lastContacts, lastP2pPeers, lastGroupRooms, lastSelectedRoomId);
        repaint();
    }

    private void submitGroupJoin() {
        String roomId = groupRoomField.getText().trim();
        if (roomId.isEmpty()) {
            return;
        }
        if (roomId.startsWith("dm:") || roomId.startsWith("p2p:")) {
            groupErrorLabel.setText("Group rooms cannot start with \"dm:\" or \"p2p:\".");
            return;
        }
        if (!Envelope.isValidRoomId(roomId)) {
            groupErrorLabel.setText("Room name must be 1-64 characters.");
            return;
        }
        groupErrorLabel.setText(" ");
        groupRoomField.setText("");
        actions.onJoinGroupRoom(roomId);
    }

    public void updateState(
            List<ContactEntry> contacts,
            List<GroupRoomEntry> groupRooms,
            String selectedRoomId) {
        updateState(contacts, List.of(), groupRooms, selectedRoomId);
    }

    public void updateState(
            List<ContactEntry> contacts,
            List<P2pPeerEntry> p2pPeers,
            List<GroupRoomEntry> groupRooms,
            String selectedRoomId) {
        this.lastContacts = contacts != null ? List.copyOf(contacts) : List.of();
        this.lastP2pPeers = p2pPeers != null ? List.copyOf(p2pPeers) : List.of();
        this.lastGroupRooms = groupRooms != null ? List.copyOf(groupRooms) : List.of();
        this.lastSelectedRoomId = selectedRoomId != null ? selectedRoomId : "";
        ThemePalette p = ThemeManager.current();

        if (contactsEnabled) {
            contactsHeader.setText(
                    "Contacts (" + lastContacts.size() + "/" + ContactStore.MAX_CONTACTS + ")");
            addContactBtn.setEnabled(lastContacts.size() < ContactStore.MAX_CONTACTS);
            contactsListPanel.removeAll();
            if (lastContacts.isEmpty()) {
                JLabel empty = new JLabel("No contacts yet. Click + Add.");
                empty.setForeground(p.textMuted);
                empty.setBorder(BorderFactory.createEmptyBorder(10, 8, 10, 8));
                empty.setAlignmentX(Component.LEFT_ALIGNMENT);
                contactsListPanel.add(empty);
            } else {
                for (ContactEntry entry : lastContacts) {
                    contactsListPanel.add(buildContactCard(
                            entry, entry.dmRoomId().equals(lastSelectedRoomId), p));
                    contactsListPanel.add(Box.createVerticalStrut(6));
                }
            }
            contactsListPanel.revalidate();
            contactsListPanel.repaint();
        }

        if (p2pEnabled) {
            p2pListPanel.removeAll();
            if (lastP2pPeers.isEmpty()) {
                JLabel empty = new JLabel("No P2P peers connected.");
                empty.setForeground(p.textMuted);
                empty.setBorder(BorderFactory.createEmptyBorder(10, 8, 10, 8));
                empty.setAlignmentX(Component.LEFT_ALIGNMENT);
                p2pListPanel.add(empty);
            } else {
                for (P2pPeerEntry entry : lastP2pPeers) {
                    p2pListPanel.add(buildP2pCard(
                            entry, entry.p2pRoomId().equals(lastSelectedRoomId), p));
                    p2pListPanel.add(Box.createVerticalStrut(6));
                }
            }
            p2pListPanel.revalidate();
            p2pListPanel.repaint();
        }

        if (groupsEnabled) {
            groupListPanel.removeAll();
            if (lastGroupRooms.isEmpty()) {
                JLabel empty = new JLabel("No group rooms joined.");
                empty.setForeground(p.textMuted);
                empty.setBorder(BorderFactory.createEmptyBorder(10, 8, 10, 8));
                empty.setAlignmentX(Component.LEFT_ALIGNMENT);
                groupListPanel.add(empty);
            } else {
                for (GroupRoomEntry entry : lastGroupRooms) {
                    groupListPanel.add(buildGroupCard(
                            entry, entry.roomId().equals(lastSelectedRoomId), p));
                    groupListPanel.add(Box.createVerticalStrut(5));
                }
            }
            groupListPanel.revalidate();
            groupListPanel.repaint();
        }
    }

    private JPanel buildContactCard(ContactEntry entry, boolean selected, ThemePalette p) {
        InteractiveCard card = new InteractiveCard(selected, entry.blocked(), 11);
        card.setLayout(new BorderLayout(4, 6));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 74));
        card.setBorder(BorderFactory.createEmptyBorder(7, 9, 7, 9));

        JPanel topRow = new JPanel(new BorderLayout(8, 0));
        topRow.setOpaque(false);
        topRow.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));

        JPanel nameAndAvatar = new JPanel(new FlowLayout(FlowLayout.LEFT, 7, 0));
        nameAndAvatar.setOpaque(false);
        nameAndAvatar.add(new ModernUi.AvatarBadge(entry.username(), 24, entry.online(), true));
        JLabel nameLabel = new JLabel(entry.username());
        nameLabel.setFont(DarkTheme.UI_FONT_BOLD);
        nameLabel.setForeground(entry.blocked() ? p.dangerFg : p.textPrimary);
        nameAndAvatar.add(nameLabel);
        topRow.add(nameAndAvatar, BorderLayout.CENTER);

        if (entry.unreadCount() > 0) {
            ModernUi.PillBadge unreadBadge = new ModernUi.PillBadge(
                    String.valueOf(entry.unreadCount()),
                    ModernUi.PillBadge.Tone.SOLID_ACCENT,
                    false);
            topRow.add(unreadBadge, BorderLayout.EAST);
        }

        MouseAdapter selectListener = new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                actions.onSelectRoom(entry.dmRoomId());
            }

            @Override
            public void mouseEntered(MouseEvent e) {
                card.setHovered(true);
            }

            @Override
            public void mouseExited(MouseEvent e) {
                card.setHovered(false);
            }
        };
        card.addMouseListener(selectListener);
        topRow.addMouseListener(selectListener);
        nameAndAvatar.addMouseListener(selectListener);
        nameLabel.addMouseListener(selectListener);

        JPanel bottomRow = new JPanel(new BorderLayout(4, 0));
        bottomRow.setOpaque(false);

        ModernUi.PillBadge statusBadge;
        if (entry.blocked()) {
            statusBadge = new ModernUi.PillBadge("Key changed", ModernUi.PillBadge.Tone.DANGER, false);
        } else if (entry.verified()) {
            statusBadge = new ModernUi.PillBadge("Verified", ModernUi.PillBadge.Tone.SUCCESS, true);
        } else {
            statusBadge = new ModernUi.PillBadge("Not verified", ModernUi.PillBadge.Tone.NEUTRAL, false);
        }
        bottomRow.add(statusBadge, BorderLayout.WEST);

        JPanel actionBtns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        actionBtns.setOpaque(false);

        JButton verifyBtn = new JButton("Verify");
        verifyBtn.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11f));
        verifyBtn.setEnabled(entry.pinned() || entry.blocked());
        ModernUi.styleButton(verifyBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(2, 8, 2, 8), 7);
        verifyBtn.setToolTipText((entry.pinned() || entry.blocked())
                ? "Verify safety fingerprint for " + entry.username()
                : "Waiting for peer's signed hello keys");
        verifyBtn.addActionListener(e -> actions.onVerifyPeer(entry.username()));

        JButton removeBtn = new JButton("Remove");
        removeBtn.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11f));
        ModernUi.styleButton(removeBtn, DarkTheme.ButtonStyle.DANGER, new Insets(2, 8, 2, 8), 7);
        removeBtn.addActionListener(e -> actions.onRemoveContact(entry.username()));

        actionBtns.add(verifyBtn);
        actionBtns.add(removeBtn);
        bottomRow.add(actionBtns, BorderLayout.EAST);

        card.add(topRow, BorderLayout.NORTH);
        card.add(bottomRow, BorderLayout.SOUTH);
        return card;
    }

    private JPanel buildP2pCard(P2pPeerEntry entry, boolean selected, ThemePalette p) {
        InteractiveCard card = new InteractiveCard(selected, entry.blocked(), 11);
        card.setLayout(new BorderLayout(4, 6));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 74));
        card.setBorder(BorderFactory.createEmptyBorder(7, 9, 7, 9));

        JPanel topRow = new JPanel(new BorderLayout(8, 0));
        topRow.setOpaque(false);
        topRow.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));

        JPanel nameAndAvatar = new JPanel(new FlowLayout(FlowLayout.LEFT, 7, 0));
        nameAndAvatar.setOpaque(false);
        nameAndAvatar.add(new ModernUi.AvatarBadge(entry.username(), 24, entry.connected(), true));
        JLabel nameLabel = new JLabel(entry.username());
        nameLabel.setFont(DarkTheme.UI_FONT_BOLD);
        nameLabel.setForeground(entry.blocked() ? p.dangerFg : p.textPrimary);
        nameAndAvatar.add(nameLabel);
        topRow.add(nameAndAvatar, BorderLayout.CENTER);

        if (entry.unreadCount() > 0) {
            ModernUi.PillBadge unreadBadge = new ModernUi.PillBadge(
                    String.valueOf(entry.unreadCount()),
                    ModernUi.PillBadge.Tone.SOLID_ACCENT,
                    false);
            topRow.add(unreadBadge, BorderLayout.EAST);
        }

        MouseAdapter selectListener = new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                actions.onSelectRoom(entry.p2pRoomId());
            }

            @Override
            public void mouseEntered(MouseEvent e) {
                card.setHovered(true);
            }

            @Override
            public void mouseExited(MouseEvent e) {
                card.setHovered(false);
            }
        };
        card.addMouseListener(selectListener);
        topRow.addMouseListener(selectListener);
        nameAndAvatar.addMouseListener(selectListener);
        nameLabel.addMouseListener(selectListener);

        JPanel bottomRow = new JPanel(new BorderLayout(4, 0));
        bottomRow.setOpaque(false);

        ModernUi.PillBadge badge;
        if (entry.blocked()) {
            badge = new ModernUi.PillBadge("Key changed", ModernUi.PillBadge.Tone.DANGER, false);
        } else if (entry.verified()) {
            badge = new ModernUi.PillBadge("Direct P2P / Verified", ModernUi.PillBadge.Tone.SUCCESS, true);
        } else {
            badge = new ModernUi.PillBadge("Direct P2P", ModernUi.PillBadge.Tone.SUCCESS, true);
        }
        bottomRow.add(badge, BorderLayout.WEST);

        JPanel actionBtns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        actionBtns.setOpaque(false);

        JButton verifyBtn = new JButton("Verify");
        verifyBtn.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11f));
        verifyBtn.setEnabled(entry.pinned() || entry.blocked());
        ModernUi.styleButton(verifyBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(2, 8, 2, 8), 7);
        verifyBtn.addActionListener(e -> actions.onVerifyPeer(entry.username()));
        actionBtns.add(verifyBtn);

        if (entry.connected()) {
            JButton discBtn = new JButton("Drop");
            discBtn.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11f));
            ModernUi.styleButton(discBtn, DarkTheme.ButtonStyle.DANGER, new Insets(2, 8, 2, 8), 7);
            discBtn.setToolTipText("Disconnect direct P2P session with " + entry.username());
            discBtn.addActionListener(e -> actions.onDisconnectP2pPeer(entry.username()));
            actionBtns.add(discBtn);
        }

        bottomRow.add(actionBtns, BorderLayout.EAST);
        card.add(topRow, BorderLayout.NORTH);
        card.add(bottomRow, BorderLayout.SOUTH);
        return card;
    }

    private JPanel buildGroupCard(GroupRoomEntry entry, boolean selected, ThemePalette p) {
        InteractiveCard card = new InteractiveCard(selected, false, 10);
        card.setLayout(new BorderLayout(6, 0));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 40));
        card.setBorder(BorderFactory.createEmptyBorder(6, 10, 6, 8));
        card.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));

        JLabel title = new JLabel("# " + entry.roomId() + (entry.joined() ? "" : " (saved)"));
        title.setFont(DarkTheme.UI_FONT_BOLD);
        title.setForeground(entry.joined() ? p.textPrimary : p.textMuted);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        right.setOpaque(false);
        if (entry.unreadCount() > 0) {
            right.add(new ModernUi.PillBadge(
                    String.valueOf(entry.unreadCount()),
                    ModernUi.PillBadge.Tone.SOLID_ACCENT,
                    false));
        }
        if (entry.joined()) {
            JButton leaveBtn = new JButton("Leave");
            leaveBtn.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11f));
            ModernUi.styleButton(leaveBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(2, 8, 2, 8), 7);
            leaveBtn.addActionListener(e -> actions.onLeaveGroupRoom(entry.roomId()));
            right.add(leaveBtn);
        }

        MouseAdapter selectListener = new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                actions.onSelectRoom(entry.roomId());
            }

            @Override
            public void mouseEntered(MouseEvent e) {
                card.setHovered(true);
            }

            @Override
            public void mouseExited(MouseEvent e) {
                card.setHovered(false);
            }
        };
        card.addMouseListener(selectListener);
        title.addMouseListener(selectListener);

        card.add(title, BorderLayout.CENTER);
        card.add(right, BorderLayout.EAST);
        return card;
    }

    private static final class InteractiveCard extends JPanel {
        private static final long serialVersionUID = 1L;
        private final boolean selected;
        private final boolean blocked;
        private final int radius;
        private boolean hovered;

        InteractiveCard(boolean selected, boolean blocked, int radius) {
            this.selected = selected;
            this.blocked = blocked;
            this.radius = radius;
            setOpaque(false);
        }

        void setHovered(boolean hovered) {
            if (this.hovered != hovered) {
                this.hovered = hovered;
                repaint();
            }
        }

        @Override
        protected void paintComponent(Graphics g) {
            ThemePalette p = ThemeManager.current();
            int w = getWidth();
            int h = getHeight();
            if (w <= 2 || h <= 2) {
                return;
            }
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                RoundRectangle2D.Float rect = new RoundRectangle2D.Float(0.75f, 0.75f, w - 1.5f, h - 1.5f, radius, radius);
                Color bg;
                Color border;
                if (blocked) {
                    bg = p.dangerBg;
                    border = p.dangerColor;
                } else if (selected) {
                    bg = p.selectedBg;
                    border = p.primaryStart;
                } else if (hovered) {
                    bg = p.hoverBg;
                    border = p.border;
                } else {
                    bg = p.surfaceBg;
                    border = p.border;
                }
                g2.setColor(bg);
                g2.fill(rect);
                g2.setStroke(new BasicStroke(selected || blocked ? 1.5f : 1f));
                g2.setColor(border);
                g2.draw(rect);
            } finally {
                g2.dispose();
            }
        }
    }
}
