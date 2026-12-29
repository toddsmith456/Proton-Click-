/*
 * Country picker.  Countries are ordered by how good their best server is for
 * this account, so the top entry is effectively what "quick connect" would pick.
 */

import QtQuick 2.7
import QtQuick.Layouts 1.3
import Lomiri.Components 1.3
import Lomiri.Components.Popups 1.3

Page {
    id: page
    property var app
    property var expandedCountry: ({})

    header: PageHeader {
        id: pageHeader
        title: i18n.tr("Servers")
        trailingActionBar.actions: [
            Action {
                iconName: "reload"
                text: i18n.tr("Refresh")
                onTriggered: page.app.refresh()
            }
        ]
    }

    function filteredCountries(text) {
        if (!text || text.length === 0)
            return page.app.countries;
        var needle = text.toLowerCase();
        var out = [];
        for (var i = 0; i < page.app.countries.length; i++) {
            var country = page.app.countries[i];
            if (country.country.toLowerCase().indexOf(needle) !== -1 ||
                    country.country_code.toLowerCase().indexOf(needle) === 0) {
                out.push(country);
            }
        }
        return out;
    }

    Column {
        anchors {
            top: pageHeader.bottom
            left: parent.left
            right: parent.right
            bottom: parent.bottom
        }

        TextField {
            id: searchField
            width: parent.width
            placeholderText: i18n.tr("Search country")
            primaryItem: Icon {
                height: units.gu(2)
                width: units.gu(2)
                name: "find"
            }
        }

        ListView {
            id: list
            width: parent.width
            height: parent.height - searchField.height
            clip: true
            model: page.filteredCountries(searchField.text)

            delegate: Column {
                width: list.width

                ListItem {
                    id: countryItem
                    ListItemLayout {
                        title: modelData.flag + "  " + modelData.country
                        subtitle: {
                            if (!modelData.accessed)
                                return i18n.tr("Upgrade required");
                            var text = i18n.tr("%1 of %2 servers online")
                                .arg(modelData.online_count).arg(modelData.total_count);
                            if (modelData.secure_core)
                                text += " · " + i18n.tr("Secure Core");
                            return text;
                        }
                        Label {
                            objectName: "loadLabel"
                            text: modelData.load + "%"
                            SlotsLayout.position: SlotsLayout.Trailing
                            color: modelData.load < 50 ? "#3eb34f"
                                 : (modelData.load < 80 ? "#f2a900" : "#c7162b")
                        }
                    }
                    onClicked: {
                        if (!modelData.accessed) {
                            PopupUtils.open(upgradeDialog, page);
                            return;
                        }
                        if (page.expandedCountry.country_code === modelData.country_code) {
                            page.expandedCountry = ({});
                        } else {
                            page.expandedCountry = modelData;
                        }
                    }
                }

                Repeater {
                    model: page.expandedCountry.country_code === modelData.country_code
                           ? modelData.servers : []

                    delegate: ListItem {
                        height: units.gu(6)
                        divider.visible: true
                        ListItemLayout {
                            title: modelData.name
                            subtitle: (modelData.city || "") + (modelData.online
                                       ? "" : " · " + i18n.tr("offline"))
                        }
                        onClicked: {
                            page.app.connectTo(modelData.id);
                            page.app.popPage(page);
                        }
                    }
                }
            }
        }
    }

    Component {
        id: upgradeDialog
        Dialog {
            id: dialog
            title: i18n.tr("Upgrade required")
            text: i18n.tr("These servers need a paid Proton VPN plan. Your account's "
                          + "current plan does not include them, but free servers are "
                          + "available above.")
            Button {
                text: i18n.tr("OK")
                color: theme.palette.normal.positive
                onClicked: PopupUtils.close(dialog)
            }
        }
    }
}
