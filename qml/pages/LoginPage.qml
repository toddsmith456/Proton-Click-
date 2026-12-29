/*
 * Proton account sign-in.
 *
 * The password never leaves the device: it is turned into a bcrypt hash and
 * then into an SRP proof locally (see src/protonvpn/srp.py).  What the app
 * stores afterwards is the session token, not the password.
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
        title: i18n.tr("Sign in")
    }

    Flickable {
        anchors {
            top: pageHeader.bottom
            left: parent.left
            right: parent.right
            bottom: parent.bottom
        }
        contentHeight: form.height + units.gu(4)
        clip: true

        Column {
            id: form
            width: parent.width - units.gu(4)
            anchors.horizontalCenter: parent.horizontalCenter
            spacing: units.gu(1.5)
            topPadding: units.gu(2)

            Label {
                width: parent.width
                wrapMode: Text.WordWrap
                text: i18n.tr("Use your Proton account. Two-factor codes are asked for "
                              + "when your account has them enabled.")
                fontSize: "small"
                color: theme.palette.normal.backgroundSecondaryText
            }

            TextField {
                id: usernameField
                width: parent.width
                placeholderText: i18n.tr("Proton username or email")
                inputMethodHints: Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
                text: page.app.username
            }

            TextField {
                id: passwordField
                width: parent.width
                placeholderText: i18n.tr("Password")
                echoMode: TextInput.Password
                inputMethodHints: Qt.ImhNoAutoUppercase | Qt.ImhNoPredictiveText
            }

            Label {
                id: statusLabel
                width: parent.width
                wrapMode: Text.WordWrap
                visible: text.length > 0
                color: theme.palette.normal.negative
                fontSize: "small"
            }

            Button {
                width: parent.width
                text: i18n.tr("Sign in")
                color: theme.palette.normal.positive
                enabled: usernameField.text.length > 0 && passwordField.text.length > 0
                onClicked: {
                    statusLabel.text = i18n.tr("Contacting Proton…");
                    page.app.callBackend("backend.login",
                                         [usernameField.text, passwordField.text]);
                }
            }

            Item { width: 1; height: units.gu(1) }

            Label {
                width: parent.width
                wrapMode: Text.WordWrap
                fontSize: "x-small"
                color: theme.palette.normal.backgroundSecondaryText
                text: i18n.tr("No account? Configurations downloaded from "
                              + "account.protonvpn.com can be imported instead, "
                              + "without signing in.")
            }

            Button {
                width: parent.width
                text: i18n.tr("Import a configuration instead")
                onClicked: page.app.pushPage(Qt.resolvedUrl("ImportPage.qml"),
                                             {app: page.app})
            }
        }
    }
}
