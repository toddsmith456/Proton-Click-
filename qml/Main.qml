/*
 * Proton VPN for Ubuntu Touch - application shell.
 *
 * The Python backend is imported once here; every other page talks to it
 * through this root object (property `app`) so that page navigation stays
 * declarative and there is exactly one place where backend events are handled.
 */

import QtQuick 2.7
import QtQuick.Layouts 1.3
import io.thp.pyotherside 1.4
import Lomiri.Components 1.3
import Lomiri.Components.Popups 1.3

import "pages"

MainView {
    id: app

    property string state: "idle"
    property string stateMessage: ""
    property var activeServer: null
    property var stats: ({})
    property var capabilities: ({})
    property var settings: ({})
    property var countries: []
    property var imported: []
    property var account: ({})
    property bool loggedIn: false
    property string username: ""
    property bool busy: false
    property bool backendReady: false

    // Two-factor hand-off state (set by LoginPage, used by the 2FA dialog).
    property string pendingUid: ""
    property string pendingToken: ""

    applicationName: "protonvpn.ut"
    automaticOrientation: true
    anchorToKeyboard: true
    width: units.gu(45)
    height: units.gu(75)

    function isConnected() {
        return state === "connected";
    }

    function showError(title, text) {
        PopupUtils.open(errorDialog, app, {title: title, text: text});
    }

    function connectTo(serverId) {
        busy = true;
        python.call("backend.connect", [serverId || ""], function() {});
    }

    function refresh() {
        python.call("backend.refresh_servers", [], function() {});
    }

    function disconnectRequested() {
        busy = true;
        python.call("backend.disconnect", [], function() {});
    }

    function callBackend(method, args) {
        python.call(method, args || [], function(result) {});
    }

    // Pages cannot see Main.qml's ids, so navigation goes through these.
    function pushPage(url, properties) {
        pageStack.push(url, properties || {});
    }

    function popPage(page) {
        pageStack.pop(page);
    }

    function popToHome() {
        pageStack.pop(homePage);
    }

    Python {
        id: python

        onError: {
            console.log("[python] " + traceback);
            app.showError(i18n.tr("Backend error"), traceback);
        }

        Component.onCompleted: {
            addImportPath(Qt.resolvedUrl("../src"));
            importModule("backend", function() {
                app.backendReady = true;
                python.call("backend.init", [], function() {});
            });
        }

        onReceive: {
            switch (event) {
            case "app_info":
                var info = JSON.parse(data);
                app.settings = info.settings || {};
                app.loggedIn = info.logged_in;
                app.username = info.username || "";
                app.imported = info.imported || [];
                break;
            case "status":
                var status = JSON.parse(data);
                app.state = status.state;
                app.stateMessage = status.message;
                app.activeServer = status.server;
                app.stats = status.stats || {};
                app.capabilities = status.capabilities || {};
                break;
            case "countries":
                app.countries = JSON.parse(data);
                break;
            case "account":
                app.account = JSON.parse(data);
                break;
            case "session":
                var session = JSON.parse(data);
                app.loggedIn = session.logged_in;
                app.username = session.username || "";
                break;
            case "login_ok":
                app.loggedIn = true;
                app.username = JSON.parse(data).username;
                app.popToHome();
                break;
            case "settings":
                app.settings = JSON.parse(data);
                break;
            case "password":
                break;
            case "capabilities":
                app.capabilities = JSON.parse(data);
                break;
            case "imported":
                app.imported = JSON.parse(data);
                break;
            case "import_ready":
                var ready = JSON.parse(data);
                PopupUtils.open(importConfirmDialog, app, {profileName: ready.name,
                                                         profileText: ready.text});
                break;
            case "error":
                var error = JSON.parse(data);
                busy = false;
                if (error.needs_password) {
                    PopupUtils.open(passwordDialog, app, {reason: error.message});
                } else if (error.needs_2fa) {
                    var payload = error.payload || {};
                    app.pendingUid = payload.uid || "";
                    app.pendingToken = payload.access_token || "";
                    PopupUtils.open(twoFactorDialog, app, {});
                }
                app.showError(i18n.tr("Proton VPN"), error.message);
                break;
            case "connected":
            case "servers":
            case "import_ok":
            case "log_path":
                busy = false;
                break;
            default:
                console.log("[backend event] " + event);
                break;
            }
        }
    }

    // Poll the tunnel while it is up so the UI shows live counters.
    Timer {
        interval: 5000
        repeat: true
        running: app.isConnected()
        onTriggered: python.call("backend.poll_status", [], function() {});
    }

    PageStack {
        id: pageStack
        anchors.fill: parent

        Component.onCompleted: push(homePage)
    }

    Component { id: homePage; HomePage { app: app } }
    Component { id: loginPage; LoginPage { app: app } }
    Component { id: serverListPage; ServerListPage { app: app } }
    Component { id: importPage; ImportPage { app: app } }
    Component { id: settingsPage; SettingsPage { app: app } }

    Component {
        id: errorDialog
        Dialog {
            id: dialog
            property string title
            property string text
            title: dialog.title ? dialog.title : i18n.tr("Error")
            text: dialog.text
            Button {
                text: i18n.tr("OK")
                color: theme.palette.normal.positive
                onClicked: PopupUtils.close(dialog)
            }
        }
    }

    Component {
        id: passwordDialog
        PasswordDialog {
            app: app
            reason: ""
        }
    }

    Component {
        id: twoFactorDialog
        Dialog {
            id: dialog
            title: i18n.tr("Two-factor code")
            text: i18n.tr("Enter the 6-digit code from your authenticator app.")
            TextField {
                id: codeField
                placeholderText: "123456"
                inputMethodHints: Qt.ImhDigitsOnly
            }
            Button {
                text: i18n.tr("Verify")
                color: theme.palette.normal.positive
                onClicked: {
                    python.call("backend.login_2fa",
                                [codeField.text, app.pendingUid, app.pendingToken],
                                function() {});
                    PopupUtils.close(dialog);
                }
            }
            Button {
                text: i18n.tr("Cancel")
                onClicked: PopupUtils.close(dialog)
            }
        }
    }

    Component {
        id: importConfirmDialog
        Dialog {
            id: dialog
            property string profileName
            property string profileText
            title: i18n.tr("Import configuration")
            text: i18n.tr("Add \"%1\" as a Proton VPN profile?").arg(dialog.profileName)
            Button {
                text: i18n.tr("Import")
                color: theme.palette.normal.positive
                onClicked: {
                    python.call("backend.import_profile",
                                [dialog.profileName, dialog.profileText],
                                function() {});
                    PopupUtils.close(dialog);
                }
            }
            Button {
                text: i18n.tr("Cancel")
                onClicked: PopupUtils.close(dialog)
            }
        }
    }
}
