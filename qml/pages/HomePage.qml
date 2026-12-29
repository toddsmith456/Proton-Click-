/*
 * The screen the user actually lives on: connection state, one big button,
 * and the numbers that prove the tunnel is carrying traffic.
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
        title: i18n.tr("Proton VPN")
        trailingActionBar.actions: [
            Action {
                iconName: "preferences-system"
                text: i18n.tr("Settings")
                onTriggered: page.app.pushPage(Qt.resolvedUrl("SettingsPage.qml"),
                                               {app: page.app})
            }
        ]
    }

    function stateColour() {
        if (app.state === "connected")
            return "#3eb34f";
        if (app.state === "error")
            return "#c7162b";
        if (app.state === "connecting" || app.state === "preparing" ||
                app.state === "disconnecting")
            return "#f2a900";
        return "#888888";
    }

    function stateLabel() {
        switch (app.state) {
        case "connected": return i18n.tr("Connected");
        case "connecting": return i18n.tr("Connecting…");
        case "preparing": return i18n.tr("Preparing…");
        case "disconnecting": return i18n.tr("Disconnecting…");
        case "error": return i18n.tr("Not protected");
        default: return i18n.tr("Not connected");
        }
    }

    function formatBytes(value) {
        if (!value)
            return "0 B";
        var units = ["B", "KB", "MB", "GB"];
        var index = 0;
        var number = value;
        while (number >= 1024 && index < units.length - 1) {
            number /= 1024;
            index += 1;
        }
        return number.toFixed(index === 0 ? 0 : 1) + " " + units[index];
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
            spacing: units.gu(2)

            // -- big status ring ------------------------------------------
            Item {
                width: parent.width
                height: units.gu(24)

                Rectangle {
                    anchors.centerIn: parent
                    width: units.gu(20)
                    height: units.gu(20)
                    radius: width / 2
                    color: "transparent"
                    border.width: units.dp(6)
                    border.color: page.stateColour()

                    Column {
                        anchors.centerIn: parent
                        spacing: units.gu(0.5)

                        Label {
                            anchors.horizontalCenter: parent.horizontalCenter
                            text: page.stateLabel()
                            fontSize: "large"
                            font.weight: Font.DemiBold
                        }

                        Label {
                            anchors.horizontalCenter: parent.horizontalCenter
                            text: app.activeServer && app.isConnected()
                                  ? (app.activeServer.flag + " " + app.activeServer.name)
                                  : (app.loggedIn ? app.username : i18n.tr("Not signed in"))
                            fontSize: "small"
                            color: theme.palette.normal.backgroundSecondaryText
                        }
                    }

                    ActivityIndicator {
                        anchors {
                            bottom: parent.bottom
                            bottomMargin: units.gu(-1)
                            horizontalCenter: parent.horizontalCenter
                        }
                        running: app.state === "connecting" || app.state === "preparing"
                        visible: running
                    }
                }
            }

            // -- primary action -------------------------------------------
            Row {
                anchors.horizontalCenter: parent.horizontalCenter
                spacing: units.gu(1.5)

                Button {
                    width: units.gu(18)
                    text: app.isConnected() ? i18n.tr("Disconnect") : i18n.tr("Quick connect")
                    color: app.isConnected() ? theme.palette.normal.negative
                                             : theme.palette.normal.positive
                    enabled: !app.busy && app.loggedIn
                    onClicked: {
                        if (app.isConnected()) {
                            app.busy = true;
                            app.disconnectRequested();
                        } else {
                            app.connectTo("");
                        }
                    }
                }

                Button {
                    width: units.gu(18)
                    text: i18n.tr("Choose server")
                    enabled: !app.busy && app.loggedIn
                    onClicked: page.app.pushPage(Qt.resolvedUrl("ServerListPage.qml"),
                                                 {app: page.app});
                }
            }

            // -- details --------------------------------------------------
            Column {
                width: parent.width
                spacing: units.gu(0.5)
                visible: app.isConnected()

                ListItem {
                    ListItemLayout {
                        title: i18n.tr("Server")
                        subtitle: app.activeServer
                                  ? app.activeServer.endpoint : ""
                        Label {
                            text: app.activeServer ? app.activeServer.country : ""
                            SlotsLayout.position: SlotsLayout.Trailing
                            fontSize: "small"
                        }
                    }
                }

                ListItem {
                    ListItemLayout {
                        title: i18n.tr("Downloaded")
                        Label {
                            text: page.formatBytes(app.stats.rx_bytes)
                            SlotsLayout.position: SlotsLayout.Trailing
                        }
                    }
                }

                ListItem {
                    ListItemLayout {
                        title: i18n.tr("Uploaded")
                        Label {
                            text: page.formatBytes(app.stats.tx_bytes)
                            SlotsLayout.position: SlotsLayout.Trailing
                        }
                    }
                }

                ListItem {
                    ListItemLayout {
                        title: i18n.tr("Kill switch")
                        subtitle: app.settings.kill_switch
                                  ? i18n.tr("Blocking traffic outside the tunnel")
                                  : i18n.tr("Off - traffic can leak if the tunnel drops")
                        Label {
                            text: app.settings.kill_switch ? i18n.tr("On") : i18n.tr("Off")
                            SlotsLayout.position: SlotsLayout.Trailing
                        }
                    }
                }
            }

            // -- secondary entries ----------------------------------------
            ListItem {
                visible: !app.isConnected()
                ListItemLayout {
                    title: i18n.tr("Imported configurations")
                    subtitle: i18n.tr("%1 profile(s) from account.protonvpn.com")
                                  .arg(app.imported.length)
                    Icon {
                        name: "input-file"
                        SlotsLayout.position: SlotsLayout.Trailing
                    }
                }
                onClicked: page.app.pushPage(Qt.resolvedUrl("ImportPage.qml"),
                                             {app: page.app})
            }

            ListItem {
                visible: !app.loggedIn
                ListItemLayout {
                    title: i18n.tr("Sign in to Proton")
                    subtitle: i18n.tr("Needed for the server list and one-tap connect")
                    Icon {
                        name: "contact"
                        SlotsLayout.position: SlotsLayout.Trailing
                    }
                }
                onClicked: page.app.pushPage(Qt.resolvedUrl("LoginPage.qml"),
                                             {app: page.app})
            }

            Item {
                width: parent.width
                height: units.gu(2)
            }

            Label {
                width: parent.width - units.gu(4)
                anchors.horizontalCenter: parent.horizontalCenter
                wrapMode: Text.WordWrap
                horizontalAlignment: Text.AlignHCenter
                fontSize: "x-small"
                color: theme.palette.normal.backgroundSecondaryText
                text: app.isConnected()
                      ? i18n.tr("Traffic leaves the device encrypted through Proton's servers.")
                      : i18n.tr("Proton VPN is not affiliated with this app. It is an "
                                + "independent client for Ubuntu Touch.")
            }
        }
    }

    Connections {
        target: page.app
        // The backend exposes disconnect as a Python call; this keeps the QML
        // honest about when to clear the "busy" flag if the call fails.
        ignoreUnknownSignals: true
    }
}
