//! Default virtual desktop fixtures (displays, windows, AX trees, apps, and menu bars)
//! for [`super::VirtualLinuxDesktopBackend`].

use std::collections::BTreeMap;

use crate::{
    apps::{DesktopApp, MenuBarItem},
    types::{AxBounds, AxNode, AxRole, DesktopDisplay, DesktopWindow},
};

pub(super) struct VirtualDesktopFixture {
    pub(super) displays: Vec<DesktopDisplay>,
    pub(super) windows: Vec<DesktopWindow>,
    pub(super) ax_trees: BTreeMap<String, Vec<AxNode>>,
    pub(super) installed_apps: Vec<DesktopApp>,
    pub(super) menu_bars: BTreeMap<String, Vec<MenuBarItem>>,
}

pub(super) fn build_standard_2560x1440_fixture() -> VirtualDesktopFixture {
    let primary_display = DesktopDisplay {
        id: "eDP-1".to_owned(),
        name: "Virtual Linux Primary 2560x1440".to_owned(),
        x: 0,
        y: 0,
        width: 1280,
        height: 720,
        scale: 2.0,
        pixel_x: 0,
        pixel_y: 0,
        pixel_width: 2560,
        pixel_height: 1440,
        is_primary: true,
    };

    let editor_win = DesktopWindow {
        id: "win-editor".to_owned(),
        title: "OMS Workspace - Code Editor".to_owned(),
        app: "oms-editor".to_owned(),
        pid: Some(4100),
        x: 40,
        y: 30,
        width: 900,
        height: 620,
        focused: true,
    };

    let term_win = DesktopWindow {
        id: "win-term".to_owned(),
        title: "zsh — /home/oms".to_owned(),
        app: "oms-terminal".to_owned(),
        pid: Some(4200),
        x: 320,
        y: 120,
        width: 840,
        height: 520,
        focused: false,
    };

    let mut ax_trees = BTreeMap::new();
    ax_trees.insert("win-editor".to_owned(), vec![build_editor_ax_tree()]);
    ax_trees.insert("win-term".to_owned(), vec![build_terminal_ax_tree()]);

    let installed_apps = vec![
        DesktopApp {
            id: "oms-editor".to_owned(),
            name: "OMS Code Editor".to_owned(),
            executable: Some("/usr/bin/oms-editor".to_owned()),
            running: true,
            pid: Some(4100),
        },
        DesktopApp {
            id: "oms-terminal".to_owned(),
            name: "OMS Terminal".to_owned(),
            executable: Some("/usr/bin/oms-terminal".to_owned()),
            running: true,
            pid: Some(4200),
        },
        DesktopApp {
            id: "org.gnome.Calculator".to_owned(),
            name: "Calculator".to_owned(),
            executable: Some("/usr/bin/gnome-calculator".to_owned()),
            running: false,
            pid: None,
        },
    ];

    let mut menu_bars = BTreeMap::new();
    menu_bars.insert("win-editor".to_owned(), default_editor_menu_bar());
    menu_bars.insert("win-term".to_owned(), default_terminal_menu_bar());

    VirtualDesktopFixture {
        displays: vec![primary_display],
        windows: vec![editor_win, term_win],
        ax_trees,
        installed_apps,
        menu_bars,
    }
}

fn build_editor_ax_tree() -> AxNode {
    AxNode {
        ax_ref: "e1".to_owned(),
        role: AxRole::Window,
        native_role: "frame".to_owned(),
        title: Some("OMS Workspace - Code Editor".to_owned()),
        value: None,
        description: None,
        enabled: true,
        focused: false,
        selected: None,
        is_secure: false,
        bounds: Some(AxBounds {
            x: 40.0,
            y: 30.0,
            width: 900.0,
            height: 620.0,
        }),
        actions: Vec::new(),
        children: vec![
            AxNode {
                ax_ref: "e2".to_owned(),
                role: AxRole::Toolbar,
                native_role: "tool-bar".to_owned(),
                title: Some("Main Toolbar".to_owned()),
                value: None,
                description: None,
                enabled: true,
                focused: false,
                selected: None,
                is_secure: false,
                bounds: Some(AxBounds {
                    x: 40.0,
                    y: 30.0,
                    width: 900.0,
                    height: 40.0,
                }),
                actions: Vec::new(),
                children: vec![
                    AxNode {
                        ax_ref: "e3".to_owned(),
                        role: AxRole::Button,
                        native_role: "push-button".to_owned(),
                        title: Some("Run Checks".to_owned()),
                        value: None,
                        description: Some("Execute workspace checks".to_owned()),
                        enabled: true,
                        focused: false,
                        selected: None,
                        is_secure: false,
                        bounds: Some(AxBounds {
                            x: 60.0,
                            y: 36.0,
                            width: 110.0,
                            height: 28.0,
                        }),
                        actions: vec!["press".to_owned()],
                        children: Vec::new(),
                    },
                    AxNode {
                        ax_ref: "e4".to_owned(),
                        role: AxRole::Button,
                        native_role: "push-button".to_owned(),
                        title: Some("Open Settings".to_owned()),
                        value: None,
                        description: None,
                        enabled: true,
                        focused: false,
                        selected: None,
                        is_secure: false,
                        bounds: Some(AxBounds {
                            x: 180.0,
                            y: 36.0,
                            width: 120.0,
                            height: 28.0,
                        }),
                        actions: vec!["press".to_owned()],
                        children: Vec::new(),
                    },
                ],
            },
            AxNode {
                ax_ref: "e5".to_owned(),
                role: AxRole::TextField,
                native_role: "entry".to_owned(),
                title: Some("Search Query".to_owned()),
                value: Some("fn main".to_owned()),
                description: None,
                enabled: true,
                focused: true,
                selected: None,
                is_secure: false,
                bounds: Some(AxBounds {
                    x: 60.0,
                    y: 90.0,
                    width: 400.0,
                    height: 32.0,
                }),
                actions: vec!["focus".to_owned(), "set_value".to_owned()],
                children: Vec::new(),
            },
            AxNode {
                ax_ref: "e6".to_owned(),
                role: AxRole::StaticText,
                native_role: "label".to_owned(),
                title: Some("Status: Ready".to_owned()),
                value: Some("Ready".to_owned()),
                description: None,
                enabled: true,
                focused: false,
                selected: None,
                is_secure: false,
                bounds: Some(AxBounds {
                    x: 60.0,
                    y: 610.0,
                    width: 300.0,
                    height: 24.0,
                }),
                actions: Vec::new(),
                children: Vec::new(),
            },
        ],
    }
}

fn build_terminal_ax_tree() -> AxNode {
    AxNode {
        ax_ref: "t1".to_owned(),
        role: AxRole::Window,
        native_role: "frame".to_owned(),
        title: Some("zsh — /home/oms".to_owned()),
        value: None,
        description: None,
        enabled: true,
        focused: false,
        selected: None,
        is_secure: false,
        bounds: Some(AxBounds {
            x: 320.0,
            y: 120.0,
            width: 840.0,
            height: 520.0,
        }),
        actions: Vec::new(),
        children: vec![AxNode {
            ax_ref: "t2".to_owned(),
            role: AxRole::TextArea,
            native_role: "terminal".to_owned(),
            title: Some("Terminal Buffer".to_owned()),
            value: Some("oms@linux:~$ ".to_owned()),
            description: None,
            enabled: true,
            focused: false,
            selected: None,
            is_secure: false,
            bounds: Some(AxBounds {
                x: 320.0,
                y: 150.0,
                width: 840.0,
                height: 490.0,
            }),
            actions: vec!["focus".to_owned()],
            children: Vec::new(),
        }],
    }
}

fn default_editor_menu_bar() -> Vec<MenuBarItem> {
    vec![
        MenuBarItem {
            title: "File".to_owned(),
            path: vec!["File".to_owned()],
            enabled: true,
            checked: false,
            shortcut: None,
            children: vec![
                MenuBarItem {
                    title: "Save".to_owned(),
                    path: vec!["File".to_owned(), "Save".to_owned()],
                    enabled: true,
                    checked: false,
                    shortcut: Some("Ctrl+S".to_owned()),
                    children: Vec::new(),
                },
                MenuBarItem {
                    title: "Open Workspace".to_owned(),
                    path: vec!["File".to_owned(), "Open Workspace".to_owned()],
                    enabled: true,
                    checked: false,
                    shortcut: Some("Ctrl+O".to_owned()),
                    children: Vec::new(),
                },
            ],
        },
        MenuBarItem {
            title: "Edit".to_owned(),
            path: vec!["Edit".to_owned()],
            enabled: true,
            checked: false,
            shortcut: None,
            children: vec![MenuBarItem {
                title: "Find".to_owned(),
                path: vec!["Edit".to_owned(), "Find".to_owned()],
                enabled: true,
                checked: false,
                shortcut: Some("Ctrl+F".to_owned()),
                children: Vec::new(),
            }],
        },
    ]
}

fn default_terminal_menu_bar() -> Vec<MenuBarItem> {
    vec![MenuBarItem {
        title: "Shell".to_owned(),
        path: vec!["Shell".to_owned()],
        enabled: true,
        checked: false,
        shortcut: None,
        children: vec![MenuBarItem {
            title: "New Tab".to_owned(),
            path: vec!["Shell".to_owned(), "New Tab".to_owned()],
            enabled: true,
            checked: false,
            shortcut: Some("Ctrl+Shift+T".to_owned()),
            children: Vec::new(),
        }],
    }]
}
