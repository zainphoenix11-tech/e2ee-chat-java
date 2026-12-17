package com.e2ee.client.ui;

import com.e2ee.client.store.ContactStore;
import com.e2ee.common.Envelope;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextField;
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
import java.util.List;

/**
 * Left conversation sidebar showing encrypted contacts (online dots, unread counts,
 * Verified/Key-changed badges, Verify and Remove buttons) and group rooms.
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

    public interface Actions {
        void onSelectRoom(String roomId);

        void onAddContact();

        void onVerifyPeer(String username);

        void onRemoveContact(String username);

        void onJoinGroupRoom(String roomId);

        void onLeaveGroupRoom(String roomId);
    }

    private final Actions actions;
    private final boolean contactsEnabled;
    private final JLabel contactsHeader = new JLabel("Contacts (0/" + ContactStore.MAX_CONTACTS + ")");
    private final JButton addContactBtn = new JButton("+ Add");
    private final JPanel contactsListPanel = new JPanel();
    private final JTextField groupRoomField = new JTextField();
    private final JLabel groupErrorLabel = new JLabel(" ");
    private final JPanel groupListPanel = new JPanel();

    public SidebarPanel(Actions actions, boolean contactsEnabled) {
        this.actions = actions;
        this.contactsEnabled = contactsEnabled;
        setPreferredSize(new Dimension(285, 0));
        setMinimumSize(new Dimension(250, 0));
        setBackground(DarkTheme.BG_PANEL);
        setLayout(new BorderLayout());
        buildUi();
    }

    private void buildUi() {
        JPanel contactsSection = buildContactsSection();
        JPanel groupsSection = buildGroupsSection();

        if (!contactsEnabled) {
            add(groupsSection, BorderLayout.CENTER);
            return;
        }

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, contactsSection, groupsSection);
        split.setResizeWeight(0.62);
        split.setDividerSize(5);
        split.setBorder(null);
        split.setBackground(DarkTheme.BG_PANEL);
        add(split, BorderLayout.CENTER);
    }

    private JPanel buildContactsSection() {
        JPanel section = new JPanel(new BorderLayout(0, 6));
        section.setBackground(DarkTheme.BG_PANEL);
        section.setBorder(BorderFactory.createEmptyBorder(0, 0, 4, 0));

        JPanel header = new JPanel(new BorderLayout(6, 0));
        header.setBackground(DarkTheme.BG_PANEL);
        contactsHeader.setFont(DarkTheme.UI_FONT_BOLD);
        contactsHeader.setForeground(DarkTheme.TEXT_PRIMARY);
        DarkTheme.styleButton(addContactBtn, DarkTheme.ButtonStyle.PRIMARY, new Insets(3, 10, 3, 10));
        addContactBtn.addActionListener(e -> actions.onAddContact());
        header.add(contactsHeader, BorderLayout.WEST);
        header.add(addContactBtn, BorderLayout.EAST);
        section.add(header, BorderLayout.NORTH);

        contactsListPanel.setLayout(new BoxLayout(contactsListPanel, BoxLayout.Y_AXIS));
        contactsListPanel.setBackground(DarkTheme.BG_SURFACE);
        JScrollPane scroll = new JScrollPane(contactsListPanel);
        scroll.getVerticalScrollBar().setUnitIncrement(12);
        section.add(scroll, BorderLayout.CENTER);
        return section;
    }

    private JPanel buildGroupsSection() {
        JPanel section = new JPanel(new BorderLayout(0, 6));
        section.setBackground(DarkTheme.BG_PANEL);
        section.setBorder(BorderFactory.createEmptyBorder(4, 0, 0, 0));

        JPanel top = new JPanel(new BorderLayout(0, 4));
        top.setBackground(DarkTheme.BG_PANEL);
        JLabel header = new JLabel("Group Rooms");
        header.setFont(DarkTheme.UI_FONT_BOLD);
        header.setForeground(DarkTheme.TEXT_PRIMARY);
        top.add(header, BorderLayout.NORTH);

        JPanel joinRow = new JPanel(new BorderLayout(6, 0));
        joinRow.setBackground(DarkTheme.BG_PANEL);
        groupRoomField.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                BorderFactory.createEmptyBorder(4, 6, 4, 6)));
        groupRoomField.setToolTipText("Enter group room name (cannot start with dm:)");
        groupRoomField.addActionListener(e -> submitGroupJoin());
        JButton joinBtn = new JButton("Join");
        DarkTheme.styleButton(joinBtn, DarkTheme.ButtonStyle.PRIMARY, new Insets(3, 10, 3, 10));
        joinBtn.addActionListener(e -> submitGroupJoin());
        joinRow.add(groupRoomField, BorderLayout.CENTER);
        joinRow.add(joinBtn, BorderLayout.EAST);
        top.add(joinRow, BorderLayout.CENTER);

        groupErrorLabel.setForeground(DarkTheme.DANGER_FG);
        groupErrorLabel.setFont(DarkTheme.UI_FONT.deriveFont(11f));
        top.add(groupErrorLabel, BorderLayout.SOUTH);
        section.add(top, BorderLayout.NORTH);

        groupListPanel.setLayout(new BoxLayout(groupListPanel, BoxLayout.Y_AXIS));
        groupListPanel.setBackground(DarkTheme.BG_SURFACE);
        JScrollPane scroll = new JScrollPane(groupListPanel);
        scroll.getVerticalScrollBar().setUnitIncrement(12);
        section.add(scroll, BorderLayout.CENTER);
        return section;
    }

    private void submitGroupJoin() {
        String roomId = groupRoomField.getText().trim();
        if (roomId.isEmpty()) {
            return;
        }
        if (roomId.startsWith("dm:")) {
            groupErrorLabel.setText("Group rooms cannot start with \"dm:\".");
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
        if (contactsEnabled) {
            contactsHeader.setText(
                    "Contacts (" + contacts.size() + "/" + ContactStore.MAX_CONTACTS + ")");
            addContactBtn.setEnabled(contacts.size() < ContactStore.MAX_CONTACTS);
            contactsListPanel.removeAll();
            if (contacts.isEmpty()) {
                JLabel empty = new JLabel("No contacts yet. Click + Add.");
                empty.setForeground(DarkTheme.TEXT_MUTED);
                empty.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
                empty.setAlignmentX(Component.LEFT_ALIGNMENT);
                contactsListPanel.add(empty);
            } else {
                for (ContactEntry entry : contacts) {
                    contactsListPanel.add(buildContactCard(entry, entry.dmRoomId().equals(selectedRoomId)));
                    contactsListPanel.add(Box.createVerticalStrut(4));
                }
            }
            contactsListPanel.revalidate();
            contactsListPanel.repaint();
        }

        groupListPanel.removeAll();
        if (groupRooms.isEmpty()) {
            JLabel empty = new JLabel("No group rooms joined.");
            empty.setForeground(DarkTheme.TEXT_MUTED);
            empty.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
            empty.setAlignmentX(Component.LEFT_ALIGNMENT);
            groupListPanel.add(empty);
        } else {
            for (GroupRoomEntry entry : groupRooms) {
                groupListPanel.add(buildGroupCard(entry, entry.roomId().equals(selectedRoomId)));
                groupListPanel.add(Box.createVerticalStrut(4));
            }
        }
        groupListPanel.revalidate();
        groupListPanel.repaint();
    }

    private JPanel buildContactCard(ContactEntry entry, boolean selected) {
        Color bg = entry.blocked()
                ? DarkTheme.DANGER_BG
                : (selected ? new Color(0x2F, 0x3A, 0x52) : DarkTheme.BG_PANEL);
        Color border = entry.blocked()
                ? DarkTheme.DANGER
                : (selected ? DarkTheme.ACCENT : DarkTheme.BORDER);

        JPanel card = new JPanel(new BorderLayout(4, 4));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 68));
        card.setBackground(bg);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(border, selected ? 2 : 1),
                BorderFactory.createEmptyBorder(6, 8, 6, 8)));

        JPanel topRow = new JPanel(new BorderLayout(6, 0));
        topRow.setOpaque(false);
        topRow.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));

        JPanel nameAndDot = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        nameAndDot.setOpaque(false);
        nameAndDot.add(new StatusDot(entry.online() ? DarkTheme.SUCCESS_FG : DarkTheme.TEXT_MUTED));
        JLabel nameLabel = new JLabel(entry.username());
        nameLabel.setFont(DarkTheme.UI_FONT_BOLD);
        nameLabel.setForeground(entry.blocked() ? DarkTheme.DANGER_FG : DarkTheme.TEXT_PRIMARY);
        nameAndDot.add(nameLabel);
        topRow.add(nameAndDot, BorderLayout.CENTER);

        if (entry.unreadCount() > 0) {
            JLabel unreadBadge = new JLabel(String.valueOf(entry.unreadCount()));
            unreadBadge.setOpaque(true);
            unreadBadge.setBackground(DarkTheme.ACCENT);
            unreadBadge.setForeground(DarkTheme.TEXT_PRIMARY);
            unreadBadge.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11f));
            unreadBadge.setBorder(BorderFactory.createEmptyBorder(1, 6, 1, 6));
            topRow.add(unreadBadge, BorderLayout.EAST);
        }

        MouseAdapter selectListener = new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                actions.onSelectRoom(entry.dmRoomId());
            }
        };
        card.addMouseListener(selectListener);
        topRow.addMouseListener(selectListener);
        nameAndDot.addMouseListener(selectListener);
        nameLabel.addMouseListener(selectListener);

        JPanel bottomRow = new JPanel(new BorderLayout(4, 0));
        bottomRow.setOpaque(false);

        JLabel statusBadge = new JLabel();
        statusBadge.setOpaque(true);
        statusBadge.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11f));
        if (entry.blocked()) {
            statusBadge.setText("Key changed");
            statusBadge.setBackground(DarkTheme.DANGER_BG);
            statusBadge.setForeground(DarkTheme.DANGER_FG);
            statusBadge.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(DarkTheme.DANGER, 1),
                    BorderFactory.createEmptyBorder(1, 5, 1, 5)));
        } else if (entry.verified()) {
            statusBadge.setText("Verified");
            statusBadge.setBackground(DarkTheme.SUCCESS_BG);
            statusBadge.setForeground(DarkTheme.SUCCESS_FG);
            statusBadge.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(DarkTheme.SUCCESS_FG, 1),
                    BorderFactory.createEmptyBorder(1, 5, 1, 5)));
        } else {
            statusBadge.setText("Not verified");
            statusBadge.setBackground(DarkTheme.BG_PRIMARY);
            statusBadge.setForeground(DarkTheme.TEXT_MUTED);
            statusBadge.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createLineBorder(DarkTheme.BORDER, 1),
                    BorderFactory.createEmptyBorder(1, 5, 1, 5)));
        }
        bottomRow.add(statusBadge, BorderLayout.WEST);

        JPanel actionBtns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        actionBtns.setOpaque(false);

        JButton verifyBtn = new JButton("Verify");
        verifyBtn.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11f));
        verifyBtn.setEnabled(entry.pinned() || entry.blocked());
        DarkTheme.styleButton(verifyBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(2, 7, 2, 7));
        verifyBtn.setToolTipText((entry.pinned() || entry.blocked())
                ? "Verify safety fingerprint for " + entry.username()
                : "Waiting for peer's signed hello keys");
        verifyBtn.addActionListener(e -> actions.onVerifyPeer(entry.username()));

        JButton removeBtn = new JButton("Remove");
        removeBtn.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11f));
        DarkTheme.styleButton(removeBtn, DarkTheme.ButtonStyle.DANGER, new Insets(2, 7, 2, 7));
        removeBtn.addActionListener(e -> actions.onRemoveContact(entry.username()));

        actionBtns.add(verifyBtn);
        actionBtns.add(removeBtn);
        bottomRow.add(actionBtns, BorderLayout.EAST);

        card.add(topRow, BorderLayout.NORTH);
        card.add(bottomRow, BorderLayout.SOUTH);
        return card;
    }

    private JPanel buildGroupCard(GroupRoomEntry entry, boolean selected) {
        JPanel card = new JPanel(new BorderLayout(6, 0));
        card.setAlignmentX(Component.LEFT_ALIGNMENT);
        card.setMaximumSize(new Dimension(Integer.MAX_VALUE, 36));
        card.setBackground(selected ? new Color(0x2F, 0x3A, 0x52) : DarkTheme.BG_PANEL);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(selected ? DarkTheme.ACCENT : DarkTheme.BORDER, selected ? 2 : 1),
                BorderFactory.createEmptyBorder(5, 8, 5, 6)));
        card.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));

        JLabel title = new JLabel("# " + entry.roomId() + (entry.joined() ? "" : " (saved)"));
        title.setFont(DarkTheme.UI_FONT_BOLD);
        title.setForeground(entry.joined() ? DarkTheme.TEXT_PRIMARY : DarkTheme.TEXT_MUTED);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        right.setOpaque(false);
        if (entry.unreadCount() > 0) {
            JLabel unreadBadge = new JLabel(String.valueOf(entry.unreadCount()));
            unreadBadge.setOpaque(true);
            unreadBadge.setBackground(DarkTheme.ACCENT);
            unreadBadge.setForeground(DarkTheme.TEXT_PRIMARY);
            unreadBadge.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11f));
            unreadBadge.setBorder(BorderFactory.createEmptyBorder(1, 6, 1, 6));
            right.add(unreadBadge);
        }
        if (entry.joined()) {
            JButton leaveBtn = new JButton("Leave");
            leaveBtn.setFont(DarkTheme.UI_FONT_BOLD.deriveFont(11f));
            DarkTheme.styleButton(leaveBtn, DarkTheme.ButtonStyle.SECONDARY, new Insets(2, 7, 2, 7));
            leaveBtn.addActionListener(e -> actions.onLeaveGroupRoom(entry.roomId()));
            right.add(leaveBtn);
        }

        MouseAdapter selectListener = new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                actions.onSelectRoom(entry.roomId());
            }
        };
        card.addMouseListener(selectListener);
        title.addMouseListener(selectListener);

        card.add(title, BorderLayout.CENTER);
        card.add(right, BorderLayout.EAST);
        return card;
    }

    private static final class StatusDot extends JComponent {

        private static final long serialVersionUID = 1L;
        private final Color color;

        StatusDot(Color color) {
            this.color = color;
            setPreferredSize(new Dimension(10, 10));
            setMinimumSize(new Dimension(10, 10));
            setMaximumSize(new Dimension(10, 10));
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(color);
                g2.fillOval(1, 1, 8, 8);
            } finally {
                g2.dispose();
            }
        }
    }
}
