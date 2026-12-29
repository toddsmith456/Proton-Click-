/*
 * Ubuntu Touch has no polkit agent a click app can use, so configuring the
 * tunnel asks for the device password (the PIN or passphrase used to unlock the
 * phone) and passes it to sudo over a pipe.  It is kept in memory for the
 * session only; "Forget" drops it immediately.
 */

import QtQuick 2.7
import QtQuick.Layouts 1.3
import Lomiri.Components 1.3
import Lomiri.Components.Popups 1.3

Dialog {
    id: dialog
    property var app
    property string reason

    title: i18n.tr("Device password needed")
    text: (dialog.reason ? dialog.reason + "\n\n" : "")
          + i18n.tr("Setting up the tunnel needs administrator rights. "
                    + "Enter the PIN or passphrase you unlock this device with. "
                    + "It is used for sudo only and is never stored.")

    TextField {
        id: passwordField
        placeholderText: i18n.tr("Device password")
        echoMode: TextInput.Password
        inputMethodHints: Qt.ImhHiddenText | Qt.ImhNoAutoUppercase
                          | Qt.ImhNoPredictiveText
        onAccepted: dialog.submit()
    }

    Row {
        spacing: units.gu(1)
        anchors.horizontalCenter: parent.horizontalCenter

        Button {
            text: i18n.tr("Continue")
            color: theme.palette.normal.positive
            enabled: passwordField.text.length > 0
            onClicked: dialog.submit()
        }

        Button {
            text: i18n.tr("Cancel")
            onClicked: {
                dialog.app.callBackend("backend.forget_password", []);
                PopupUtils.close(dialog);
            }
        }
    }

    function submit() {
        dialog.app.callBackend("backend.set_password", [passwordField.text]);
        PopupUtils.close(dialog);
        passwordField.text = "";
    }
}
