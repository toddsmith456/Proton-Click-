/*
 * Settings, plus the diagnostics that make a device-specific problem debuggable
 * from the phone itself (WireGuard backend in use, sudo/helper state, log path).
 */

import QtQuick 2.7
import QtQuick.Layouts 1.3
import Lomiri.Components 1.3
import Lomiri.Components.Popups 1.3

Page {
    id: page
    property var app

    header: PageHeader {
        id: pageHeader
        title: i18n.tr("Settings")
    }

    Flickable {
        anchors {
            top: pageHeader.bottom
            left: parent.left
            right: parent.right
            bottom: parent.bottom
        }
        contentHeight: content.height + units.gu(4)
        clip: true

        Column {
            id: content
            width: parent.width
            spacing: units.gu(0.5)

            ListItem {
                ListItemLayout {
                    title: i18n.tr("Kill switch")
                    subtitle: i18n.tr("Reject traffic that would leave outside the tunnel")
                }
                Switch {
                    SlotsLayout.position: SlotsLayout.Trailing
                    checked: app.settings.kill_switch === true
                    onCheckedChanged: page.app.callBackend(
                        "backend.update_settings",
                        [JSON.stringify({kill_switch: checked})])
                }
            }

            ListItem {
                ListItemLayout {
                    title: i18n.tr("IPv6 inside the tunnel")
                    subtitle: i18n.tr("Leave off if your carrier breaks IPv6")
                }
                Switch {
                    SlotsLayout.position: SlotsLayout.Trailing
                    checked: app.settings.ipv6 === true
                    onCheckedChanged: page.app.callBackend(
                        "backend.update_settings",
                        [JSON.stringify({ipv6: checked})])
                }
            }

            ListItem {
                ListItemLayout {
                    title: i18n.tr("Include Secure Core servers")
                    subtitle: i18n.tr("Requires a paid plan")
                }
                Switch {
                    SlotsLayout.position: SlotsLayout.Trailing
                    checked: app.settings.secure_core === true
                    onCheckedChanged: {
                        page.app.callBackend("backend.update_settings",
                                             [JSON.stringify({secure_core: checked})]);
                        page.app.refresh();
                    }
                }
            }

            ListItem {
                ListItemLayout {
                    title: i18n.tr("WireGuard port")
                    subtitle: app.settings.port === 0
                              ? i18n.tr("Automatic (443)")
                              : i18n.tr("Port %1").arg(app.settings.port)
                }
                onClicked: PopupUtils.open(portDialog, page)
            }

            ListItem {
                ListItemLayout {
                    title: i18n.tr("Client version")
                    subtitle: app.settings.app_version
                              ? app.settings.app_version
                              : i18n.tr("Built-in default")
                    Icon {
                        name: "edit"
                        SlotsLayout.position: SlotsLayout.Trailing
                    }
                }
                onClicked: PopupUtils.open(versionDialog, page)
            }

            ListItem {
                ListItemLayout {
                    title: i18n.tr("Check device support")
                    subtitle: i18n.tr("Kernel WireGuard, userspace fallback, iptables")
                }
                onClicked: page.app.callBackend("backend.probe", [])
            }

            Column {
                width: parent.width
                visible: page.app.capabilities &&
                         Object.keys(page.app.capabilities).length > 0
                topPadding: units.gu(1)

                Label {
                    width: parent.width - units.gu(2)
                    anchors.horizontalCenter: parent.horizontalCenter
                    wrapMode: Text.WordWrap
                    fontSize: "x-small"
                    text: JSON.stringify(page.app.capabilities, null, 2)
                }
            }

            ListItem {
                ListItemLayout {
                    title: i18n.tr("Sign out")
                    subtitle: app.username
                    Icon {
                        name: "system-log-out"
                        SlotsLayout.position: SlotsLayout.Trailing
                    }
                }
                onClicked: page.app.callBackend("backend.logout", [])
            }

            Label {
                width: parent.width - units.gu(4)
                anchors.horizontalCenter: parent.horizontalCenter
                topPadding: units.gu(2)
                wrapMode: Text.WordWrap
                horizontalAlignment: Text.AlignHCenter
                fontSize: "x-small"
                color: theme.palette.normal.backgroundSecondaryText
                text: i18n.tr("Independent client. Proton VPN is a trademark of "
                              + "Proton AG, which does not publish this app.")
            }
        }
    }

    Component {
        id: portDialog
        Dialog {
            id: dialog
            title: i18n.tr("WireGuard port")
            text: i18n.tr("Ports 443 and 51820 are the most reliable. "
                          + "Automatic uses 443 first.")
            Row {
                spacing: units.gu(1)
                Button {
                    text: i18n.tr("Automatic")
                    onClicked: page.applyPort(0, dialog)
                }
                Button {
                    text: "443"
                    onClicked: page.applyPort(443, dialog)
                }
                Button {
                    text: "51820"
                    onClicked: page.applyPort(51820, dialog)
                }
                Button {
                    text: "88"
                    onClicked: page.applyPort(88, dialog)
                }
            }
            Button {
                text: i18n.tr("Close")
                onClicked: PopupUtils.close(dialog)
            }
        }
    }

    Component {
        id: versionDialog
        Dialog {
            id: dialog
            title: i18n.tr("Client version")
            text: i18n.tr("Proton periodically retires client versions, and the app "
                          + "normally works around that by itself. Leave this empty "
                          + "unless you need to force a specific client version, "
                          + "e.g. 5.30.0.0 or windows-vpn@4.22.0+deb12.")
            TextField {
                id: versionField
                placeholderText: i18n.tr("automatic (recommended)")
                text: app.settings.app_version || ""
            }
            Button {
                text: i18n.tr("Save")
                color: theme.palette.normal.positive
                onClicked: {
                    page.app.callBackend("backend.app_version_override",
                                         [versionField.text]);
                    PopupUtils.close(dialog);
                }
            }
            Button {
                text: i18n.tr("Cancel")
                onClicked: PopupUtils.close(dialog)
            }
        }
    }

    function applyPort(port, dialog) {
        page.app.callBackend("backend.update_settings", [JSON.stringify({port: port})]);
        PopupUtils.close(dialog);
    }
}
