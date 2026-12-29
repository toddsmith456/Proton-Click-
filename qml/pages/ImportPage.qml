/*
 * Importing configurations downloaded from account.protonvpn.com.
 *
 * This path works without signing in and without Proton's API, which makes it
 * the fallback when the API refuses this client version.  Only WireGuard
 * configuration files are accepted, and hook directives (PostUp/PreUp) are
 * rejected rather than executed - see src/protonvpn/wireguard.py.
 */

import QtQuick 2.7
import QtQuick.Layouts 1.3
import Lomiri.Components 1.3
import Lomiri.Components.Popups 1.3

Page {
    id: page
    property var app
    property bool showPaste: false

    header: PageHeader {
        id: pageHeader
        title: i18n.tr("Import")
    }

    Column {
        anchors {
            top: pageHeader.bottom
            left: parent.left
            right: parent.right
            bottom: parent.bottom
        }
        spacing: units.gu(1)

        ListItem {
            ListItemLayout {
                title: i18n.tr("Paste a configuration")
                subtitle: i18n.tr("WireGuard .conf from account.protonvpn.com/downloads")
                Icon {
                    name: "edit-paste"
                    SlotsLayout.position: SlotsLayout.Trailing
                }
            }
            onClicked: page.showPaste = !page.showPaste
        }

        Column {
            width: parent.width
            visible: page.showPaste
            spacing: units.gu(1)

            TextArea {
                id: pasteArea
                width: parent.width - units.gu(2)
                anchors.horizontalCenter: parent.horizontalCenter
                height: units.gu(12)
                placeholderText: "[Interface]\nPrivateKey = …\nAddress = 10.2.0.2/32\n"
                                 + "DNS = 10.2.0.1\n\n[Peer]\nPublicKey = …\n"
                                 + "AllowedIPs = 0.0.0.0/0\nEndpoint = …:51820"
            }

            TextField {
                id: nameField
                width: parent.width - units.gu(2)
                anchors.horizontalCenter: parent.horizontalCenter
                placeholderText: i18n.tr("Name for this profile")
                text: "proton"
            }

            Button {
                width: parent.width - units.gu(2)
                anchors.horizontalCenter: parent.horizontalCenter
                text: i18n.tr("Import")
                color: theme.palette.normal.positive
                enabled: pasteArea.text.length > 0 && nameField.text.length > 0
                onClicked: {
                    page.app.callBackend("backend.import_profile",
                                         [nameField.text, pasteArea.text]);
                    page.showPaste = false;
                    pasteArea.text = "";
                }
            }
        }

        Label {
            width: parent.width - units.gu(2)
            anchors.horizontalCenter: parent.horizontalCenter
            wrapMode: Text.WordWrap
            fontSize: "small"
            color: theme.palette.normal.backgroundSecondaryText
            text: i18n.tr("Profiles are stored in the app's private directory with "
                          + "mode 0600. They contain a private key: do not share them.")
        }

        ListView {
            id: profileList
            width: parent.width
            height: parent.height - units.gu(20)
            clip: true
            model: page.app.imported
            delegate: ListItem {
                ListItemLayout {
                    title: modelData.name
                    subtitle: i18n.tr("Tap to connect")
                    Icon {
                        name: "network-vpn"
                        SlotsLayout.position: SlotsLayout.Trailing
                    }
                }
                leadingActions: ListItemActions {
                    actions: [
                        Action {
                            iconName: "delete"
                            text: i18n.tr("Delete")
                            onTriggered: page.app.callBackend(
                                "backend.delete_imported_profile", [modelData.name])
                        }
                    ]
                }
                onClicked: {
                    page.app.busy = true;
                    page.app.callBackend("backend.connect_imported",
                                         [modelData.name]);
                    page.app.popPage(page);
                }
            }
        }
    }
}
