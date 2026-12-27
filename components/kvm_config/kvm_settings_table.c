/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The single source of truth for every user-visible setting. Adding a row here
 * is enough: it is persisted, validated, exposed over REST and rendered by the
 * settings panel without further code.
 *
 * NVS keys are limited to 15 characters.
 */
#include "kvm_settings.h"

#include "sdkconfig.h"

/* Derive an ENUM's .max from its choices array so the two can't drift
 * (the schema iterates choices[0..max]; a short array reads OOB). */
#define ENUM_MAX(arr) ((int)(sizeof(arr) / sizeof((arr)[0]) - 1))

static const char *const s_codec_choices[] = {"mjpeg", "h264"};
/* Kinds of notification, bit 0 first: the order of kvm_notify_ev_t. */
/* Must match kvm_notify_ev_t: append, never reorder. */
static const char *const s_notify_ev[] = {"watch", "flat", "area", "clip", "netlog", "tskey", "release"};
static const char *const s_notify_ev_labels[] = {
    "A watched phrase on the screen", "Blank screen", "Screen area", "Dashcam clip",
    "Target log alert", "Tailscale key running out", "New firmware"};
#define NOTIFY_EV_ALL ((1 << 7) - 1)
#define NOTIFY_EV_DEF (NOTIFY_EV_ALL & ~(1 << 1)) /* all but the blank screen */
static const char *const s_edid_choices[] = {"full", "1080p30", "720p", "1024x768", "480p", "1080p50"};
static const char *const s_mouse_choices[] = {"absolute", "relative"};
static const char *const s_media_choices[] = {"auto", "cdrom", "disk"};
static const char *const s_rtc_chip_choices[] = {"Auto", "Off", "DS3231", "PCF8563 / BM8563",
                                                 "PCF85063", "PCF8523"};
static const char *const s_rtc_bus_choices[] = {"The capture board's I2C", "Its own pins"};
static const char *const s_log_choices[] = {"error", "warn", "info", "debug"};

#ifndef CONFIG_KVM_BTN_COUNT
#define CONFIG_KVM_BTN_COUNT 4
#endif
#ifndef CONFIG_KVM_BTN_GPIO_DEFAULT
#define CONFIG_KVM_BTN_GPIO_DEFAULT -1
#define CONFIG_KVM_BTN_PRESS_DEFAULT 0
#define CONFIG_KVM_BTN_HOLD_DEFAULT 0
#endif
#ifndef CONFIG_KVM_BTN2_GPIO_DEFAULT
#define CONFIG_KVM_BTN2_GPIO_DEFAULT -1
#define CONFIG_KVM_BTN2_PRESS_DEFAULT 0
#define CONFIG_KVM_BTN2_HOLD_DEFAULT 0
#endif
#ifndef CONFIG_KVM_BTN1_NAME
#define CONFIG_KVM_BTN1_NAME "Button 1"
#define CONFIG_KVM_BTN2_NAME "Button 2"
#endif

/* Must match k_bauds in kvm_serial.c. */
static const char *const s_baud_choices[] = {"9600",   "19200",  "38400",  "57600",
                                             "115200", "230400", "460800", "921600"};
static const char *const s_usb_serial_choices[] = {"off", "console", "tools"};
static const char *const s_pad_choices[] = {"off", "switch", "switch_alone", "xinput",
                                            "xinput_alone", "xbox"};
/* What the button on the box does. Order must match k_actions[] in
   components/kvm_sched/button.c. */
static const char *const s_btn_action_choices[] = {"nothing", "power", "power off (hold)", "reset",
                                                   "wake (WoL)", "runbook", "save clip", "screenshot",
                                                   "hotspot on/off", "next network mode",
                                                   "Ethernet / WiFi", "next display page",
                                                   "display on/off", "power on over USB",
                                                   "menu on the screen", "next machine"};

static const char *const s_codec_labels[] = {"MJPEG", "H.264"};
static const char *const s_media_labels[] = {"Auto", "CD-ROM", "Disk"};
static const char *const s_usbname_choices[] = {"espkvm", "plain", "custom"};
static const char *const s_edidid_choices[] = {"espkvm", "plain", "custom"};
static const char *const s_edidid_labels[] = {"ESP-KVM", "Plain (HDMI)", "Custom"};
static const char *const s_usbname_labels[] = {"ESP-KVM", "Plain (Generic USB Device)", "Custom"};
static const char *const s_pad_labels[] = {"Off", "Nintendo Switch", "Nintendo Switch, pad only",
                                           "Xbox 360 (XInput)", "Xbox 360, pad only", "Original Xbox"};
static const char *const s_log_labels[] = {"Errors", "Warnings", "Info", "Debug"};
static const char *const s_usb_serial_labels[] = {"Off", "Serial console", "ESP-KVM Tools"};

/* clang-format off */
static const kvm_setting_t s_settings[] = {
    /* ---- video ---------------------------------------------------------- */
    {
        .key = "vid_codec", .section = "video", .group = "Picture", .type = KVM_VT_ENUM,
        .title = "Stream codec",
        .help = "H.264 costs a fraction of the bandwidth of MJPEG on a screen that "
                "barely changes, and about a third of the frame rate. Browsers decode "
                "it through WebCodecs, which they offer on HTTPS pages only, so it is "
                "unusable over plain HTTP until TLS is in place.",
        .min = 0, .max = ENUM_MAX(s_codec_choices), .def = 0, .choices = s_codec_choices,
        .requires_cap = KVM_CAP_H264,
        .flags = KVM_SF_PROFILE,
        .labels = s_codec_labels,
    },
    {
        .key = "jpg_quality", .section = "video", .group = "Picture", .type = KVM_VT_INT,
        .title = "JPEG quality",
        .help = "Higher is sharper and larger. Only affects the MJPEG codec.",
        .min = 1, .max = 100, .def = CONFIG_KVM_JPEG_QUALITY, .requires_cap = KVM_CAP_MJPEG,
        .flags = KVM_SF_PROFILE,
    },
    {
        .key = "h264_kbps", .section = "video", .group = "Picture", .type = KVM_VT_INT,
        .title = "H.264 bitrate",
        .help = "Target bitrate for the hardware encoder.",
        .min = 500, .max = 20000, .def = 4000, .requires_cap = KVM_CAP_H264,
        .flags = KVM_SF_PROFILE,
        .unit = "kbit/s",
    },
    {
        .key = "vid_fps_max", .section = "video", .group = "Picture", .type = KVM_VT_INT,
        .title = "Frame rate limit",
        .help = "Upper bound on encoded frames per second. Lower it to save bandwidth "
                "on a slow link.",
        .min = 1, .max = 60, .def = 60, .requires_cap = KVM_CAP_VIDEO,
        .flags = KVM_SF_PROFILE,
        .unit = "fps",
    },
    {
        .key = "vid_adapt", .section = "video", .group = "Picture", .type = KVM_VT_BOOL,
        .title = "Skip unchanged frames",
        .help = "Stop sending while the target's screen is static. Drops the bitrate to "
                "nearly zero on an idle desktop. MJPEG only: H.264 already codes an "
                "unchanged screen as a frame of a few hundred bytes.",
        .def = 1, .requires_cap = KVM_CAP_VIDEO,
    },
    {
        .key = "h264_guard", .section = "video", .group = "Picture", .type = KVM_VT_BOOL,
        .title = "Rebuild a stuck H.264 encoder",
        .help = "The encoder's rate controller can settle at its coarsest setting and "
                "stay there: the picture goes to visible blocks on a screen that is not "
                "moving, and nothing short of building a new encoder brings it back. "
                "With this on, keyframes that collapse to a fraction of their usual size "
                "are taken as that fault and the encoder is rebuilt - a lost frame, once "
                "every two minutes at most. Turn it off if a screen of yours is being "
                "rebuilt for no reason; the log says when it happens.",
        .def = 1, .requires_cap = KVM_CAP_H264,
    },
    {
        .key = "edid_prof", .section = "video", .group = "HDMI input", .type = KVM_VT_ENUM,
        .title = "EDID profile",
        .help = "What this device claims to be, as a monitor - the target picks its "
                "output mode from what is offered here. \"Full\" advertises the common "
                "modes from 640x480 up to 1920x1080@30. \"720p\" and \"1024x768\" stop "
                "lower, which is often what you want: a smaller picture encodes faster "
                "and costs less bandwidth. \"1080p30\" offers that one mode alone, for a "
                "source that refuses a list. \"480p\" offers 720x480 and nothing bigger, "
                "for old consoles and TV boxes. \"1080p50\", the default, is \"Full\" with "
                "1920x1080@50 first: the target sends a frame every 20 ms instead of 33, "
                "so the pointer shows up sooner, for a frame or two a second less. It also "
                "offers 1280x1024 and 1600x900 at 60 Hz. Only "
                "boards with a rev 3.x chip and a TC358743 take 50 Hz; others get "
                "\"Full\". Text modes stay on offer either way, so a BIOS still comes "
                "through as text.",
        .min = 0, .max = ENUM_MAX(s_edid_choices), .def = 5, .choices = s_edid_choices,
        .requires_cap = KVM_CAP_EDID, .flags = KVM_SF_REBOOT | KVM_SF_PROFILE,
    },
    /* Uploading recordings and screenshots: a destination of the operator's
       own. WebDAV is the first; empty address = no upload buttons. */
    /* One column per destination in the console's table; WebDAV is the first. */
    {
        .key = "scr_watch", .section = "video", .group = "Screen watch", .type = KVM_VT_BOOL,
        .title = "Watch the screen for words",
        .help = "Read a text screen even when nobody is looking, and raise an alert "
                "when it says one of the phrases below. This is the case a KVM is "
                "bought for - a machine that fell over at three in the morning - so it "
                "keeps working with the console closed. Costs one pass over the frame "
                "a second, and only while the target is showing text.",
        .def = 0, .requires_cap = KVM_CAP_VIDEO,
    },
    {
        .key = "scr_match", .section = "video", .group = "Screen watch", .type = KVM_VT_STR,
        .title = "Phrases to watch for",
        .help = "Comma-separated, matched without regard to case, anywhere on a line - "
                "for example: no boot device, kernel panic, press F1 to continue. An "
                "alert is raised the moment one appears and cleared when it goes, and "
                "every phrase on screen is named, not only the first; the log records "
                "both, and Home Assistant gets a sensor if MQTT is on.",
        .def_str = "", .max_len = 255, .requires_cap = KVM_CAP_VIDEO,
        .visible_key = "scr_watch", .visible_val = 1,
    },

    /* ---- input ---------------------------------------------------------- */
    {
        .key = "mouse_mode", .section = "input", .group = "Pointer", .type = KVM_VT_ENUM,
        .title = "Pointer mode",
        .help = "Absolute puts the target's cursor exactly where you click and is "
                "the right choice almost always. Relative is for software that "
                "captures the pointer, such as games and 3D viewers, and for "
                "SteamOS in game mode, where the absolute one does not move. In "
                "relative mode the console hides your own cursor while in "
                "control, so the target's is the only one; Esc gives it back. The "
                "target gets one USB mouse, of the kind picked here, so a change "
                "unplugs the device from the target for a moment.",
        .min = 0, .max = ENUM_MAX(s_mouse_choices), .def = 0, .choices = s_mouse_choices, .requires_cap = KVM_CAP_HID,
        .flags = KVM_SF_PROFILE,
    },
    /* A target with several screens: an absolute pointer addresses the whole
       desktop, not the one screen captured. Read by the console only. */
    {
        .key = "jiggle_s", .section = "input", .group = "Pointer", .type = KVM_VT_INT,
        .title = "Mouse jiggler",
        .help = "0 turns it off. Otherwise the pointer is nudged one pixel and put straight "
                "back this often, so the target does not lock or fall asleep while you are "
                "watching it. It stands aside whenever you are using the mouse yourself, and "
                "does nothing when no target is attached.",
        .min = 0, .max = 3600, .def = 0, .requires_cap = KVM_CAP_HID,
        .unit = "s",
    },

    {
        .key = "usb_legacy", .section = "input", .group = "Target", .type = KVM_VT_BOOL,
        .title = "Old BIOS keyboard",
        .help = "For an old BIOS that does not see the keyboard. The target then gets one "
                "plain keyboard at USB 1.1 speed, the way a real keyboard looks. The mouse, "
                "media keys and virtual media are off while this is on. Takes effect after "
                "a restart.",
        .def = 0, .requires_cap = KVM_CAP_HID, .flags = KVM_SF_REBOOT | KVM_SF_PROFILE,
    },
    {
        .key = "usb_pad", .section = "input", .group = "Target", .type = KVM_VT_ENUM,
        .title = "Gamepad",
        .help = "A game controller for the target, and a gamepad panel in the console; a "
                "controller plugged into your own computer works through it too. "
                "\"Nintendo Switch\": a HORI Pokken pad. \"Xbox 360 (XInput)\": a "
                "wired Xbox 360 pad, for Windows, a Steam Deck and Linux. \"Original Xbox\": the "
                "original Xbox pad, always alone; the console's controller port needs an "
                "adapter to a USB socket. The pad joins the keyboard and mouse; the "
                "\"pad only\" choices show the pad and nothing else, the way the real one "
                "looks - Windows needs that for the Xbox pad, and a console may ignore a pad "
                "with company. Takes effect after a restart.",
        .min = 0, .max = ENUM_MAX(s_pad_choices), .def = 0, .choices = s_pad_choices,
        .requires_cap = KVM_CAP_HID, .flags = KVM_SF_REBOOT | KVM_SF_PROFILE,
        .labels = s_pad_labels,
    },
    {
        .key = "type_delay", .section = "input", .group = "Keyboard", .type = KVM_VT_INT,
        .title = "Paste keystroke delay",
        .help = "Raise it if the target drops characters while text is being pasted.",
        .min = 1, .max = 200, .def = 8, .requires_cap = KVM_CAP_HID,
        .unit = "ms",
    },
    {
        /* Runbooks, the same shape as the macros: a JSON array of {name, script}
         * the console edits, in a section the settings panel does not render.
         * The size is what one PUT of the settings can carry. */
        .key = "runbooks_json", .section = "runbooks", .type = KVM_VT_STR,
        .title = "Runbooks",
        .help = "Saved runbooks, edited from the Runbooks panel.",
        .def_str = "[]", .max_len = 3000, .requires_cap = KVM_CAP_RUNBOOK,
    },
    {
        .key = "sched_enable", .section = "schedules", .type = KVM_VT_BOOL,
        .title = "Run schedules",
        .help = "Let the device fire scheduled actions. It needs the clock set over the network.",
        .def = 0, .requires_cap = KVM_CAP_SCHED,
    },
    /* The clock. The keys keep their schedule names so saved values carry over;
     * they sit in System because recordings use the clock too. */
    {
        .key = "time_sync", .section = "system", .group = "Clock", .type = KVM_VT_BOOL,
        .title = "Set the clock over the network",
        .help = "Recordings and screenshots are named by the clock, and schedules run by it. "
                "Without this, the console sets the clock when you sign in. Schedules set it "
                "over the network anyway.",
        .def = 0, .requires_cap = KVM_CAP_SCHED,
    },
    {
        .key = "sched_ntp", .section = "system", .group = "Clock", .type = KVM_VT_STR,
        .title = "Time server (NTP)",
        .help = "Where the clock is set from. A name on the local network works with no internet.",
        .def_str = "pool.ntp.org", .max_len = 64, .requires_cap = KVM_CAP_SCHED,
        .visible_key = "time_sync", .visible_val = 1,
    },
    {
        .key = "sched_tz", .section = "system", .group = "Clock", .type = KVM_VT_STR,
        .title = "Time zone",
        .help = "Pick your city; the browser's own zone is at the top of the list. File names and schedules use it. "
                "Stored as a POSIX TZ string, e.g. MSK-3 or CET-1CEST,M3.5.0,M10.5.0/3.",
        .def_str = "UTC0", .max_len = 48, .requires_cap = KVM_CAP_SCHED,
    },
    /* A battery-backed clock chip, for the time after a restart with no
     * network. Auto finds the common ones; the rest must be named. */
    {
        .key = "rtc_chip", .section = "system", .group = "Clock", .type = KVM_VT_ENUM,
        .title = "Clock chip",
        .help = "A battery-backed clock module keeps the time through a restart with no network. "
                "Auto finds a DS3231 (or DS3231M, DS3232) and a PCF8563 or BM8563. A PCF85063 or "
                "PCF8523 shares an address with something else and must be named here. Off leaves "
                "the bus alone. Only the DS3231 has been tried on hardware.",
        .min = 0, .max = ENUM_MAX(s_rtc_chip_choices), .def = 0, .choices = s_rtc_chip_choices,
        .requires_cap = KVM_CAP_GPIO, .flags = KVM_SF_REBOOT,
    },
    {
        .key = "rtc_bus", .section = "system", .group = "Clock", .type = KVM_VT_ENUM,
        .title = "Clock chip wiring",
        .help = "Where the module is wired. The capture board's I2C is pins 3 (SDA) and 5 (SCL) "
                "of the 40-pin header on most boards, and a DS3231 for Raspberry Pi plugs "
                "straight on there. Own pins puts it on a second I2C bus.",
        .min = 0, .max = ENUM_MAX(s_rtc_bus_choices), .def = 0, .choices = s_rtc_bus_choices,
        .requires_cap = KVM_CAP_GPIO, .flags = KVM_SF_REBOOT | KVM_SF_SHOW_NE,
        .visible_key = "rtc_chip", .visible_val = 1,
    },
    {
        .key = "rtc_sda", .section = "system", .group = "Clock", .type = KVM_VT_INT,
        .title = "Clock chip SDA",
        .help = "The data line of the clock module's own bus.",
        .min = -1, .max = 54, .def = -1, .requires_cap = KVM_CAP_GPIO, .flags = KVM_SF_PIN | KVM_SF_REBOOT,
        .visible_key = "rtc_bus", .visible_val = 1,
    },
    {
        .key = "rtc_scl", .section = "system", .group = "Clock", .type = KVM_VT_INT,
        .title = "Clock chip SCL",
        .help = "The clock line of the clock module's own bus.",
        .min = -1, .max = 54, .def = -1, .requires_cap = KVM_CAP_GPIO, .flags = KVM_SF_PIN | KVM_SF_REBOOT,
        .visible_key = "rtc_bus", .visible_val = 1,
    },
    {
        /* The schedules themselves, the same shape as macros and runbooks: a
         * JSON array the console edits, in a section the settings panel does
         * not render. */
        .key = "schedules_json", .section = "schedules", .type = KVM_VT_STR,
        .title = "Schedules",
        .help = "Saved schedules, edited from the Automation panel.",
        .def_str = "[]", .max_len = 3000, .requires_cap = KVM_CAP_SCHED,
    },
    {
        .key = "notify_enable", .section = "notify", .type = KVM_VT_BOOL,
        .title = "Send notifications",
        .help = "Send a message when something happens on the target: a watched phrase, a "
                "blank screen, a dashcam clip. The table below picks what goes where.",
        .def = 0, .requires_cap = KVM_CAP_NOTIFY,
    },
    {
        .key = "notify_snap", .section = "notify", .type = KVM_VT_BOOL,
        .title = "Attach a screenshot",
        .help = "Send the screen with the message, where the channel can carry a picture.",
        .def = 1, .requires_cap = KVM_CAP_NOTIFY,
        .visible_key = "notify_enable", .visible_val = 1,
    },
    {
        .key = "notify_log", .section = "notify", .type = KVM_VT_BOOL,
        .title = "Attach recent log",
        .help = "Include the tail of the device log with the message - the context around an alert.",
        .def = 0, .requires_cap = KVM_CAP_NOTIFY,
        .visible_key = "notify_enable", .visible_val = 1,
    },
    {
        .key = "notify_url", .section = "notify", .group = "Where", .type = KVM_VT_STR,
        .title = "Webhook URL",
        .help = "A URL to POST a small JSON message to. The body is "
                "{\"title\":\"...\",\"message\":\"...\",\"device\":\"<hostname>\"}, "
                "with a \"log\" field added when the log tail is switched on above, sent as "
                "application/json; anything answering 2xx counts as delivered. Optional.",
        .def_str = "", .max_len = 200, .requires_cap = KVM_CAP_NOTIFY,
        .visible_key = "notify_enable", .visible_val = 1,
    },
    {
        .key = "notify_ntfy_url", .section = "notify", .group = "Where", .type = KVM_VT_STR,
        .title = "ntfy topic",
        .help = "The topic to post to, such as https://ntfy.sh/a-long-name-nobody-guesses, or "
                "a topic on your own ntfy server. Subscribe to the same topic in the ntfy app. "
                "Anyone who knows a topic on ntfy.sh can read it, so pick a long name. Optional.",
        .def_str = "", .max_len = 200, .requires_cap = KVM_CAP_NOTIFY,
        .visible_key = "notify_enable", .visible_val = 1,
    },
    {
        .key = "notify_ntfy_key", .section = "notify", .group = "Where", .type = KVM_VT_STR,
        .title = "ntfy access token",
        .help = "For a topic that needs a login: an access token (tk_...), or user:password. "
                "Empty if it needs none.",
        .def_str = "", .max_len = 100, .requires_cap = KVM_CAP_NOTIFY, .flags = KVM_SF_SECRET,
        .visible_key = "notify_enable", .visible_val = 1,
    },
    /* What goes where: a mask per channel, a bit per kind of event, in the
       order of kvm_notify_ev_t. A test and the "alerts dropped" note go
       everywhere. The blank screen starts off, as it always did. */
    {
        .key = "notify_hook_ev", .section = "notify", .group = "What goes where", .type = KVM_VT_INT,
        .title = "Webhook",
        .help = "A dashcam clip is named, with its file on the card.",
        .min = 0, .max = NOTIFY_EV_ALL, .def = NOTIFY_EV_DEF, .choices = s_notify_ev, .labels = s_notify_ev_labels,
        .requires_cap = KVM_CAP_NOTIFY, .flags = KVM_SF_MASK,
        .visible_key = "notify_enable", .visible_val = 1,
    },
    {
        .key = "notify_ntfy_ev", .section = "notify", .group = "What goes where", .type = KVM_VT_INT,
        .title = "ntfy",
        .help = "The screenshot goes as an attachment where the server takes them, else the text alone. "
                "A dashcam clip is named, with its file on the card.",
        .min = 0, .max = NOTIFY_EV_ALL, .def = NOTIFY_EV_DEF, .choices = s_notify_ev, .labels = s_notify_ev_labels,
        .requires_cap = KVM_CAP_NOTIFY, .flags = KVM_SF_MASK,
        .visible_key = "notify_enable", .visible_val = 1,
    },

    /* ---- storage -------------------------------------------------------- */
    {
        .key = "msc_enable", .section = "storage", .group = "Virtual media", .type = KVM_VT_BOOL,
        .title = "Expose virtual media",
        .help = "Present a USB drive to the target that it can boot from. Off keeps the "
                "device a plain keyboard and mouse, which also frees the USB endpoints the "
                "drive would use. Adding or removing the drive re-enumerates the device to "
                "the target, so it takes effect after a restart; swapping the image once the "
                "drive exists does not.",
        .def = 0, .requires_cap = KVM_CAP_MSC, .flags = KVM_SF_REBOOT,
    },
    {
        .key = "msc_mode", .section = "storage", .group = "Virtual media", .type = KVM_VT_ENUM,
        .title = "Media type",
        .help = "How an image is presented to the target. \"Auto\" serves a .iso as a "
                "CD-ROM (so it boots and mounts as an optical drive) and any other file "
                "as a removable disk - the right choice almost always. Force \"CD-ROM\" or "
                "\"Disk\" only if a file is misnamed. Handing over the whole card is picked "
                "in the Media panel, not here. Switching the type re-attaches the USB drive.",
        .min = 0, .max = ENUM_MAX(s_media_choices), .def = 0, .choices = s_media_choices, .requires_cap = KVM_CAP_MSC,
        .labels = s_media_labels,
        .visible_key = "msc_enable", .visible_val = 1,
    },
    {
        /* The active medium, chosen from the Media panel (a file name, or "@rescue"
         * / "@wholesd"). Kept out of the settings panel - section "storage_hidden"
         * is not one the panel renders - so the Media panel is the single place it
         * is picked, rather than showing the same choice twice. */
        .key = "msc_image", .section = "storage_hidden", .type = KVM_VT_STR,
        .title = "Mounted image",
        .help = "File on the microSD card currently offered to the target.",
        .def_str = "", .max_len = 63, .requires_cap = KVM_CAP_MSC,
    },
    {
        .key = "msc_url", .section = "storage_hidden", .type = KVM_VT_STR,
        .title = "Image URL",
        .help = "An image on a web server that the target boots without it being copied to "
                "the card, used while the mounted image is \"@url\". The server must answer "
                "HTTP Range requests. Secret: a link may carry a password or a signed token.",
        .def_str = "", .max_len = 500, .requires_cap = KVM_CAP_MSC, .flags = KVM_SF_SECRET,
    },

    /* ---- power ---------------------------------------------------------- */
    {
        .key = "pwr_wol_mac", .section = "power", .group = "Wake-on-LAN", .type = KVM_VT_STR,
        .title = "Target MAC for Wake-on-LAN",
        .help = "The target's Ethernet MAC, e.g. AA:BB:CC:DD:EE:FF. The Wake button sends "
                "it a magic packet. The target must have Wake-on-LAN enabled in its BIOS and "
                "keep standby power.",
        .def_str = "", .max_len = 17, .requires_cap = KVM_CAP_WOL,
    },
    /* Pins, so the console offers only what is free on this board. The defaults
     * come from Kconfig and are picked per board clear of everything else,
     * because two settings on one GPIO is now refused rather than obeyed. */

    /* A KVM switch in front of several machines: its select button on a GPIO,
     * a TESmart switch over the network, a switch on a serial port, or a
     * hotkey typed on the keyboard. See kvm_atx.h. */

    /* The buttons on the box - see components/kvm_sched/button.c. Button 1
     * keeps the keys it had when it was the only one. Each next button shows
     * once the one before it has a pin, so an unused list stays one line. */
#define BTN_PRESS_HELP                                                                         \
    "What a short press does: the target's power button, a hard power off, reset, "            \
    "Wake-on-LAN, a runbook (named below), saving the dashcam's last seconds as a clip, or a " \
    "screenshot to the card. On a board with WiFi it can also change the connection, which "   \
    "restarts the device: \"hotspot on/off\" goes to its own hotspot and back to the mode it " \
    "had, \"next network mode\" steps through them all, \"Ethernet / WiFi\" swaps the two. "   \
    "\"next display page\" and \"display on/off\" drive the status display. "                 \
    "\"power on over USB\" sends the wake signal a keyboard sends. \"menu on the screen\" "    \
    "opens a menu on the status display: a short press moves to the next item, a hold picks " \
    "it, and Back at the end closes it. \"next machine\" presses the KVM switch's button."
#define BTN_HOLD_HELP "What holding it for 1.5 s does. It fires as soon as it has been held long enough, so you know it took."
#define BTN_RUNBOOK_HELP "The name of the runbook, for either action set to \"runbook\"."
#define BTN_HIGH_HELP                                                                      \
    "Off for a button that connects the pin to ground, which is the usual kind and the " \
    "M5Stack Unit Button. On for one that connects it to 3V3."
#define BTN_GPIO_HELP                                                                      \
    "A push button on a free pin: the M5Stack Unit Button on a Grove port (its yellow "    \
    "wire), or any switch to ground. -1 for none. Not tried with real hardware yet."
#define BTN_ROWS(GROUP, K_GPIO, K_PRESS, K_HOLD, K_RB, K_HIGH, GPIO_DEF, PRESS_DEF, HOLD_DEF, PREV, PREV_VAL, PREV_FLAG, DEP) \
    {                                                                                            \
        .key = K_GPIO, .section = "buttons", .group = GROUP, .type = KVM_VT_INT,                 \
        .title = "GPIO", .help = BTN_GPIO_HELP,                                                  \
        .min = -1, .max = 54, .def = GPIO_DEF, .requires_cap = -1, .flags = KVM_SF_PIN | PREV_FLAG, \
        .visible_key = PREV, .visible_val = PREV_VAL,                                            \
    },                                                                                           \
    {                                                                                            \
        .key = K_PRESS, .section = "buttons", .group = GROUP, .type = KVM_VT_ENUM,               \
        .title = "A short press", .help = BTN_PRESS_HELP,                                        \
        .min = 0, .max = ENUM_MAX(s_btn_action_choices), .def = PRESS_DEF,                       \
        .choices = s_btn_action_choices, .requires_cap = -1,                                     \
        .visible_key = DEP, .visible_val = -1, .flags = KVM_SF_SHOW_NE,                          \
    },                                                                                           \
    {                                                                                            \
        .key = K_HOLD, .section = "buttons", .group = GROUP, .type = KVM_VT_ENUM,                \
        .title = "Held for 1.5 s", .help = BTN_HOLD_HELP,                                        \
        .min = 0, .max = ENUM_MAX(s_btn_action_choices), .def = HOLD_DEF,                        \
        .choices = s_btn_action_choices, .requires_cap = -1,                                     \
        .visible_key = DEP, .visible_val = -1, .flags = KVM_SF_SHOW_NE,                          \
    },                                                                                           \
    {                                                                                            \
        .key = K_RB, .section = "buttons", .group = GROUP, .type = KVM_VT_STR,                   \
        .title = "Runbook to run", .help = BTN_RUNBOOK_HELP,                                     \
        .def_str = "", .max_len = 47, .requires_cap = -1,                                        \
        .visible_key = DEP, .visible_val = -1, .flags = KVM_SF_SHOW_NE,                          \
    },                                                                                           \
    {                                                                                            \
        .key = K_HIGH, .section = "buttons", .group = GROUP, .type = KVM_VT_BOOL,                \
        .title = "Reads high when pressed", .help = BTN_HIGH_HELP,                               \
        .def = 0, .requires_cap = -1,                                                            \
        .visible_key = DEP, .visible_val = -1, .flags = KVM_SF_SHOW_NE,                          \
    }
/* How many buttons this board offers, and whether button 1's pin is the
 * board's own (a closed box like the JetKVM Mini). A hidden pin never equals
 * -2, which is what keeps a row out of sight; the rows under a fixed pin hang
 * on nothing, since their pin is never shown. */
#define BTN_ROWS_X(...) BTN_ROWS(__VA_ARGS__) /* expands the *_SHOW lists first */
#if CONFIG_KVM_BTN1_FIXED
#define BTN1_SHOW "btn_gpio", -2, 0, NULL
#define BTN2_PREV NULL /* button 1's pin is never shown, so do not wait for it */
#else
#define BTN1_SHOW NULL, 0, 0, "btn_gpio"
#define BTN2_PREV "btn_gpio"
#endif
#if CONFIG_KVM_BTN2_FIXED
#define BTN2_SHOW "btn2_gpio", -2, 0, NULL
#define BTN3_PREV NULL
#elif CONFIG_KVM_BTN_COUNT >= 2
#define BTN2_SHOW BTN2_PREV, -1, KVM_SF_SHOW_NE, "btn2_gpio"
#define BTN3_PREV "btn2_gpio"
#else
#define BTN2_SHOW "btn2_gpio", -2, 0, "btn2_gpio"
#define BTN3_PREV "btn2_gpio"
#endif
#if CONFIG_KVM_BTN_COUNT >= 3
#define BTN3_SHOW BTN3_PREV, -1, KVM_SF_SHOW_NE
#else
#define BTN3_SHOW "btn3_gpio", -2, 0
#endif
#if CONFIG_KVM_BTN_COUNT >= 4
#define BTN4_SHOW "btn3_gpio", -1, KVM_SF_SHOW_NE
#else
#define BTN4_SHOW "btn4_gpio", -2, 0
#endif
    BTN_ROWS_X(CONFIG_KVM_BTN1_NAME, "btn_gpio", "btn_press", "btn_hold", "btn_runbook", "btn_active_high",
               CONFIG_KVM_BTN_GPIO_DEFAULT, CONFIG_KVM_BTN_PRESS_DEFAULT, CONFIG_KVM_BTN_HOLD_DEFAULT, BTN1_SHOW),
    BTN_ROWS_X(CONFIG_KVM_BTN2_NAME, "btn2_gpio", "btn2_press", "btn2_hold", "btn2_runbook", "btn2_high",
               CONFIG_KVM_BTN2_GPIO_DEFAULT, CONFIG_KVM_BTN2_PRESS_DEFAULT, CONFIG_KVM_BTN2_HOLD_DEFAULT,
               BTN2_SHOW),
    BTN_ROWS_X("Button 3", "btn3_gpio", "btn3_press", "btn3_hold", "btn3_runbook", "btn3_high", -1, 0, 0,
               BTN3_SHOW, "btn3_gpio"),
    BTN_ROWS_X("Button 4", "btn4_gpio", "btn4_press", "btn4_hold", "btn4_runbook", "btn4_high", -1, 0, 0,
               BTN4_SHOW, "btn4_gpio"),

    {
        .key = "ser_enable", .section = "power", .group = "Serial console", .type = KVM_VT_BOOL,
        .title = "Serial console",
        .help = "The target's serial port, for a machine with no screen at all - a NAS, a "
                "router, a server - or one that shows its BIOS over serial. Wire the target's "
                "TX to the RX pin below and its RX to the TX pin, plus ground. 3.3 V logic "
                "(a Raspberry Pi, a router's header) goes straight in; a real RS-232 port "
                "(9-pin, +-12 V) needs a MAX3232 module in between, or it damages the pin.",
        .def = 0, .requires_cap = KVM_CAP_GPIO,
    },
    {
        .key = "usb_serial", .section = "power", .group = "Serial console", .type = KVM_VT_ENUM,
        .title = "Serial port over USB",
        .help = "A serial port on the USB cable the target already has, so no wires. Linux "
                "sees it as /dev/ttyACM0, Windows as a COM port, macOS as /dev/cu.usbmodem*. "
                "\"Serial console\": the serial console uses it instead of the pins below; on Linux "
                "run a login on it with \"systemctl enable --now serial-getty@ttyACM0\". "
                "\"ESP-KVM Tools\": for the small program of that name on the target, which shows "
                "what the machine is and shares its clipboard. Takes effect after a restart.",
        .min = 0, .max = ENUM_MAX(s_usb_serial_choices), .def = 0, .choices = s_usb_serial_choices,
        .requires_cap = KVM_CAP_HID, .flags = KVM_SF_REBOOT,
        .labels = s_usb_serial_labels,
    },
    {
        .key = "ser_tx", .section = "power", .group = "Serial console", .type = KVM_VT_INT,
        .title = "TX pin (to the target's RX)",
        .help = "The GPIO this device sends on. -1 until you pick one.",
        .min = -1, .max = 54, .def = -1, .requires_cap = KVM_CAP_GPIO, .flags = KVM_SF_PIN,
        .visible_key = "ser_enable", .visible_val = 1,
    },
    {
        .key = "ser_rx", .section = "power", .group = "Serial console", .type = KVM_VT_INT,
        .title = "RX pin (from the target's TX)",
        .help = "The GPIO this device listens on. -1 until you pick one.",
        .min = -1, .max = 54, .def = -1, .requires_cap = KVM_CAP_GPIO, .flags = KVM_SF_PIN,
        .visible_key = "ser_enable", .visible_val = 1,
    },
    {
        .key = "ser_baud", .section = "power", .group = "Serial console", .type = KVM_VT_ENUM,
        .title = "Speed (baud)",
        .help = "What the target's console runs at; 115200 for Linux and most boards, 9600 "
                "or 115200 for a PC BIOS. Always 8 data bits, no parity, one stop bit.",
        .min = 0, .max = ENUM_MAX(s_baud_choices), .def = 4, .choices = s_baud_choices,
        .requires_cap = KVM_CAP_GPIO,
        .visible_key = "ser_enable", .visible_val = 1,
    },

    /* ---- audio ---------------------------------------------------------- */
#if CONFIG_KVM_ENABLE_SPEAKER
#endif

    /* ---- network -------------------------------------------------------- */
    {
        .key = "net_hostname", .section = "network", .group = "Address", .type = KVM_VT_STR,
        .title = "Hostname",
        .help = "Also the mDNS name: <hostname>.local",
        .def_str = CONFIG_KVM_MDNS_HOSTNAME, .max_len = 31, .requires_cap = -1,
        .flags = KVM_SF_REBOOT,
    },
    {
        .key = "net_mdns_ident", .section = "network", .group = "Address", .type = KVM_VT_BOOL,
        .title = "Say on the network that this is an ESP-KVM",
        .help = "Adds the product and the board to the mDNS announcement, and an "
                "_espkvm._tcp service, so a discovery tool or a script can find every "
                "ESP-KVM on the network. Off, only the hostname is announced. The "
                "firmware version is never announced.",
        .def = 0, .requires_cap = -1, .flags = KVM_SF_REBOOT,
    },
    {
        .key = "net_dhcp", .section = "network", .group = "Address", .type = KVM_VT_BOOL,
        .title = "Obtain address automatically",
        .def = 1, .requires_cap = KVM_CAP_NET_STATIC, .flags = KVM_SF_REBOOT,
    },
    {
        .key = "net_ip", .section = "network", .group = "Address", .type = KVM_VT_STR,
        .title = "Static address", .def_str = "", .max_len = 15,
        .requires_cap = KVM_CAP_NET_STATIC, .flags = KVM_SF_REBOOT,
        .visible_key = "net_dhcp", .visible_val = 0,
    },
    {
        .key = "net_mask", .section = "network", .group = "Address", .type = KVM_VT_STR,
        .title = "Netmask", .def_str = "255.255.255.0", .max_len = 15,
        .requires_cap = KVM_CAP_NET_STATIC, .flags = KVM_SF_REBOOT,
        .visible_key = "net_dhcp", .visible_val = 0,
    },
    {
        .key = "net_gw", .section = "network", .group = "Address", .type = KVM_VT_STR,
        .title = "Gateway", .def_str = "", .max_len = 15,
        .requires_cap = KVM_CAP_NET_STATIC, .flags = KVM_SF_REBOOT,
        .visible_key = "net_dhcp", .visible_val = 0,
    },
    {
        .key = "net_dns", .section = "network", .group = "Address", .type = KVM_VT_STR,
        .title = "DNS server", .def_str = "", .max_len = 15,
        .requires_cap = KVM_CAP_NET_STATIC, .flags = KVM_SF_REBOOT,
        .visible_key = "net_dhcp", .visible_val = 0,
    },
    {
        .key = "net_ipv6", .section = "network", .group = "Address", .type = KVM_VT_BOOL,
        .title = "IPv6",
        .help = "Also answer on an IPv6 address, alongside IPv4. There is nothing to "
                "configure: the address comes from the router's advertisements. Turn it "
                "off to keep the device off IPv6 entirely.",
        .def = 1, .requires_cap = -1, .flags = KVM_SF_REBOOT,
    },
#if CONFIG_KVM_ENABLE_USB_NET
    {
        .key = "usb_net", .section = "network", .group = "USB network", .type = KVM_VT_BOOL,
        .title = "Network over the target's USB cable",
        .help = "For a device with no network cable of its own. The target gets a USB "
                "network card, \"ESP-KVM Network\"; share the target's connection on it "
                "(macOS: Internet Sharing; Linux: a \"Shared to other computers\" "
                "connection; Windows: Internet Connection Sharing, and if the card has no "
                "driver, pick Microsoft's \"UsbNcm Host Device\" for it in Device "
                "Manager) and this device takes "
                "an address from it. Ethernet and WiFi stay first while they are up. "
                "The link is there only while the target's system is running and "
                "sharing: not in its BIOS, while it restarts or after it crashes, so "
                "keep another way in for those. Uses the endpoints of the serial "
                "port over USB or the gamepad, so it may not fit with all of them, and not "
                "with the old BIOS keyboard or a pad-only gamepad. Needs Require login on, "
                "since the target reaches the console over it. Takes effect after a restart.",
        .def = 0, .requires_cap = KVM_CAP_HID, .flags = KVM_SF_REBOOT,
    },
#endif

    /* ---- wifi (boards with an ESP32-C6 co-processor only) ---------------- */
    /* KVM_SF_SECRET means write-only over the API - and never in a log line.
     * The console hands the device log to anyone signed in, and people paste it
     * into public bug reports; a passphrase that reaches ESP_LOG is published.
     * See components/kvm_log. */

    /* The safety net for a device nobody can walk up to (kvm_web/net_guard.c). */
    {
        .key = "net_trial", .section = "network", .group = "Safety net", .type = KVM_VT_BOOL,
        .title = "Undo a network change that cuts the device off",
        .help = "After a change to Wi-Fi, the address, Tailscale or WireGuard, the device "
                "checks for 10 minutes that it is still on the network (and on the VPN, if "
                "the change came over it). If not, it puts the old settings back and "
                "restarts. Opening the console in that time also keeps the change.",
        .def = 1, .requires_cap = -1,
    },
    {
        .key = "net_watchdog", .section = "network", .group = "Safety net", .type = KVM_VT_BOOL,
        .title = "Restart when the network is gone for long",
        .help = "With no working network for 30 minutes, the device restarts, then waits "
                "longer each time: 1, 2 and 4 hours, then every 6 hours. It does not "
                "restart while a recording runs or while the Ethernet cable is simply "
                "unplugged. If the Wi-Fi chip does not start at all, the first restarts "
                "come after 2 and 5 minutes.",
        .def = 1, .requires_cap = -1,
    },

    /* ---- vpn / wireguard ------------------------------------------------- */

    /* ---- vpn / tailscale ------------------------------------------------- */

    /* ---- mqtt / home assistant ------------------------------------------ */
    {
        .key = "mqtt_enable", .section = "mqtt", .group = "Broker", .type = KVM_VT_BOOL,
        .title = "Publish to MQTT",
        .help = "Report status to an MQTT broker and appear in Home Assistant "
                "(auto-discovered). Off by default; costs nothing when off.",
        .def = 0, .requires_cap = -1,
    },
    {
        .key = "mqtt_host", .section = "mqtt", .group = "Broker", .type = KVM_VT_STR,
        .title = "Broker host",
        .help = "Hostname or IP of the MQTT broker, e.g. the Home Assistant host.",
        .def_str = "", .max_len = 63, .requires_cap = -1,
        .visible_key = "mqtt_enable", .visible_val = 1,
    },
    {
        .key = "mqtt_port", .section = "mqtt", .group = "Broker", .type = KVM_VT_INT,
        .title = "Broker port",
        .help = "1883 for plain MQTT, 8883 for MQTT over TLS.",
        .min = 1, .max = 65535, .def = 1883, .requires_cap = -1,
        .visible_key = "mqtt_enable", .visible_val = 1,
    },
    {
        .key = "mqtt_tls", .section = "mqtt", .group = "Broker", .type = KVM_VT_BOOL,
        .title = "Use TLS",
        .help = "Connect with mqtts. Set the port to 8883 as well.",
        .def = 0, .requires_cap = -1,
        .visible_key = "mqtt_enable", .visible_val = 1,
    },
    {
        .key = "mqtt_verify", .section = "mqtt", .group = "Broker", .type = KVM_VT_BOOL,
        .title = "Verify broker certificate",
        .help = "With TLS on, check the broker's certificate against the built-in "
                "CA bundle (public CAs, e.g. Let's Encrypt). Turn off for a broker "
                "with a self-signed certificate.",
        .def = 1, .requires_cap = -1,
        .visible_key = "mqtt_tls", .visible_val = 1,
    },
    {
        .key = "mqtt_user", .section = "mqtt", .group = "Broker", .type = KVM_VT_STR,
        .title = "Username",
        .help = "Leave empty for an anonymous broker.",
        .def_str = "", .max_len = 47, .requires_cap = -1,
        .visible_key = "mqtt_enable", .visible_val = 1,
    },
    {
        .key = "mqtt_pass", .section = "mqtt", .group = "Broker", .type = KVM_VT_STR,
        .title = "Password",
        .help = "Stored on the device; never sent back to the console.",
        .def_str = "", .max_len = 63, .flags = KVM_SF_SECRET, .requires_cap = -1,
        .visible_key = "mqtt_enable", .visible_val = 1,
    },
    {
        .key = "mqtt_base", .section = "mqtt", .group = "What it publishes", .type = KVM_VT_STR,
        .title = "Base topic",
        .help = "Topic prefix; the device id is appended, e.g. espkvm/a1b2c3.",
        .def_str = "espkvm", .max_len = 31, .requires_cap = -1,
        .visible_key = "mqtt_enable", .visible_val = 1,
    },
    {
        .key = "mqtt_disco", .section = "mqtt", .group = "What it publishes", .type = KVM_VT_STR,
        .title = "Discovery prefix",
        .help = "Home Assistant MQTT discovery prefix. Default suits a stock HA.",
        .def_str = "homeassistant", .max_len = 31, .requires_cap = -1,
        .visible_key = "mqtt_enable", .visible_val = 1,
    },
    {
        .key = "mqtt_interval", .section = "mqtt", .group = "What it publishes", .type = KVM_VT_INT,
        .title = "Publish interval",
        .help = "How often telemetry is published.",
        .min = 5, .max = 3600, .def = 30, .requires_cap = -1,
        .unit = "s",
        .visible_key = "mqtt_enable", .visible_val = 1,
    },
    {
        .key = "mqtt_snap", .section = "mqtt", .group = "What it publishes", .type = KVM_VT_BOOL,
        .title = "Send a picture with a screen alert",
        .help = "When the screen watch fires, publish a still of the screen as a "
                "camera in Home Assistant, so the notification carries what the "
                "machine actually shows. The button is always there; this only "
                "decides whether an alert takes a picture by itself. Works on "
                "either codec, and a 1080p frame is a few hundred kilobytes over "
                "the broker.",
        .def = 0, .requires_cap = -1,
        .visible_key = "mqtt_enable", .visible_val = 1,
    },

    /* ---- security ------------------------------------------------------- */
    {
        .key = "sec_https", .section = "security", .group = "Access", .type = KVM_VT_BOOL,
        .title = "Serve over HTTPS",
        .help = "Uses a self-signed certificate generated on first boot. Disable only "
                "on a trusted network or behind a VPN.",
        .def = 1, .requires_cap = KVM_CAP_HTTPS, .flags = KVM_SF_REBOOT,
    },
    {
        .key = "sec_auth", .section = "security", .group = "Access", .type = KVM_VT_BOOL,
        .title = "Require login",
        .def = 1, .requires_cap = KVM_CAP_HTTPS, .flags = KVM_SF_REBOOT,
    },
    {
        .key = "sec_user", .section = "security", .group = "Access", .type = KVM_VT_STR,
        .title = "Username", .def_str = "admin", .max_len = 31, .requires_cap = KVM_CAP_HTTPS,
    },
    {
        .key = "agent_api", .section = "security", .group = "Access", .type = KVM_VT_BOOL,
        .title = "Agent REST API",
        .help = "Enables the plain-REST snapshot and keyboard/mouse endpoints "
                "(/api/v1/video/frame.jpg, /api/v1/hid/*) used to drive the target "
                "from an AI agent or a script. Off by default: it grants the same "
                "control the console already has, over a simpler interface, so turn "
                "it on only when you mean to hand that control to a program.",
        .def = 0, .requires_cap = -1,
    },

    /* ---- system --------------------------------------------------------- */
    {
        .key = "usb_name", .section = "usb", .group = "Names", .type = KVM_VT_ENUM,
        .title = "USB name on the target",
        .help = "What the target's device list calls this device. \"Plain\": Generic USB "
                "Device, USB Disk, USB Speaker. \"Custom\": names and USB IDs of your own. "
                "Takes effect after a restart.",
        .min = 0, .max = ENUM_MAX(s_usbname_choices), .def = 0, .choices = s_usbname_choices,
        .requires_cap = KVM_CAP_HID, .flags = KVM_SF_REBOOT, .labels = s_usbname_labels,
    },
    {
        .key = "usb_mfr", .section = "usb", .group = "Names", .type = KVM_VT_STR,
        .title = "USB manufacturer",
        .help = "Up to 32 plain Latin characters. The virtual drive shows the first 8. "
                "Empty: ESP-KVM.",
        .def_str = "ESP-KVM", .max_len = 32, .requires_cap = KVM_CAP_HID, .flags = KVM_SF_REBOOT,
        .visible_key = "usb_name", .visible_val = 2,
    },
    {
        .key = "usb_product", .section = "usb", .group = "Names", .type = KVM_VT_STR,
        .title = "USB product",
        .help = "Up to 32 plain Latin characters. The virtual drive shows the first 16. "
                "Empty: ESP-KVM.",
        .def_str = "ESP-KVM", .max_len = 32, .requires_cap = KVM_CAP_HID, .flags = KVM_SF_REBOOT,
        .visible_key = "usb_name", .visible_val = 2,
    },
    {
        .key = "usb_sn", .section = "usb", .group = "Names", .type = KVM_VT_STR,
        .title = "USB serial number",
        .help = "Empty: made from the device's MAC address, so it differs between devices.",
        .def_str = "", .max_len = 32, .requires_cap = KVM_CAP_HID, .flags = KVM_SF_REBOOT,
        .visible_key = "usb_name", .visible_val = 2,
    },
    {
        .key = "usb_vid", .section = "usb", .group = "Names", .type = KVM_VT_STR,
        .title = "USB vendor ID",
        .help = "4 hex digits. 303A is Espressif's. ESP-KVM Tools on the "
                "target finds the device by these IDs, so with other IDs it does not see it. "
                "Use only an ID that is yours to use.",
        .def_str = "303A", .max_len = 6, .requires_cap = KVM_CAP_HID, .flags = KVM_SF_REBOOT,
        .visible_key = "usb_name", .visible_val = 2,
    },
    {
        .key = "usb_pid", .section = "usb", .group = "Names", .type = KVM_VT_STR,
        .title = "USB product ID",
        .help = "4 hex digits. Empty: one of 4012, 4013, 4032 or 4033, by the serial port "
                "and speaker settings. A set ID stays the same when those change, and "
                "Windows may then need the device removed in Device Manager once.",
        .def_str = "", .max_len = 6, .requires_cap = KVM_CAP_HID, .flags = KVM_SF_REBOOT,
        .visible_key = "usb_name", .visible_val = 2,
    },
    {
        .key = "edid_ident", .section = "system", .group = "Seen by the target", .type = KVM_VT_ENUM,
        .title = "Monitor name on the target",
        .help = "What the target's display settings call this device. \"Plain\": a monitor "
                "named HDMI, with no product code or serial number. \"Custom\": a name and "
                "codes of your own. A change makes it a new monitor to the target, which may "
                "then pick another resolution. Takes effect after a restart.",
        .min = 0, .max = ENUM_MAX(s_edidid_choices), .def = 0, .choices = s_edidid_choices,
        .requires_cap = KVM_CAP_EDID, .flags = KVM_SF_REBOOT, .labels = s_edidid_labels,
    },
    {
        .key = "edid_name", .section = "system", .group = "Seen by the target", .type = KVM_VT_STR,
        .title = "Monitor name",
        .help = "Up to 13 plain Latin characters. Empty: ESP-KVM.",
        .def_str = "ESP-KVM", .max_len = 13, .requires_cap = KVM_CAP_EDID, .flags = KVM_SF_REBOOT,
        .visible_key = "edid_ident", .visible_val = 2,
    },
    {
        .key = "edid_mfr", .section = "system", .group = "Seen by the target", .type = KVM_VT_STR,
        .title = "Monitor maker code",
        .help = "3 letters, the maker's PnP ID, such as ESP. Empty: ESP.",
        .def_str = "ESP", .max_len = 3, .requires_cap = KVM_CAP_EDID, .flags = KVM_SF_REBOOT,
        .visible_key = "edid_ident", .visible_val = 2,
    },
    {
        .key = "edid_product", .section = "system", .group = "Seen by the target", .type = KVM_VT_STR,
        .title = "Monitor product code",
        .help = "Up to 4 hex digits. Empty: 8888.",
        .def_str = "8888", .max_len = 4, .requires_cap = KVM_CAP_EDID, .flags = KVM_SF_REBOOT,
        .visible_key = "edid_ident", .visible_val = 2,
    },
    {
        .key = "edid_serial", .section = "system", .group = "Seen by the target", .type = KVM_VT_STR,
        .title = "Monitor serial number",
        .help = "A number up to 4294967295. Empty: 2290649088.",
        .def_str = "2290649088", .max_len = 10, .requires_cap = KVM_CAP_EDID, .flags = KVM_SF_REBOOT,
        .visible_key = "edid_ident", .visible_val = 2,
    },
    {
        .key = "upd_check", .section = "system", .group = "Updates", .type = KVM_VT_BOOL,
        .title = "Offer firmware updates",
        .help = "The browser asks the address below whether a newer build exists and offers to "
                "install it. With the project's own address it also tells check.espkvm.io, once "
                "a day and again after an update, this device's random id, its board, its version and the chip revision, so "
                "the author can count the devices in use. The counts also go on to Google "
                "Analytics, under a hash of the id, never the id or your address. The id is not taken from the hardware; "
                "erasing the flash makes a new one. The device itself asks only when New firmware "
                "is ticked for a channel under Notifications: once a day, and it sends nothing "
                "about itself when it does.",
        .def = 0, .requires_cap = KVM_CAP_OTA,
    },
    {
        .key = "upd_url", .section = "system", .group = "Updates", .type = KVM_VT_STR,
        .title = "Update manifest",
        .help = "URL of a manifest.json describing the newest build. The project's own builds "
                "are published at the default address; point it at your fork, or at a file "
                "server inside your network, and it will use that instead. Whatever it points "
                "at is what gets written to the device, so point it somewhere you trust.",
        .def_str = CONFIG_KVM_UPDATE_URL,
        .max_len = 200, .requires_cap = KVM_CAP_OTA,
        .visible_key = "upd_check", .visible_val = 1,
    },

    {
        .key = "fw_fetch", .section = "system", .group = "Updates", .type = KVM_VT_BOOL,
        .title = "Let the device fetch releases itself",
        .help = "Off by default, and deliberately so: a KVM often sits where nothing is "
                "supposed to reach the internet, and it does not talk to GitHub unless it is "
                "told to. Turn it on and the console can offer any published release - which "
                "is how you go back to an earlier one, since the browser is not allowed to "
                "download the image itself. Ordinary updates do not need this; the browser "
                "fetches those and hands them over.",
        .def = 0, .requires_cap = KVM_CAP_OTA,
        .visible_key = "upd_check", .visible_val = 1,
    },

    {
        .key = "therm_guard", .section = "system", .group = "Thermal", .type = KVM_VT_BOOL,
        .title = "Thermal protection",
        .help = "Cap the frame rate when the chip gets warm and stop encoding if it gets hot. "
                "Keyboard, mouse and the web interface keep running either way - a KVM that "
                "stops accepting keystrokes because it is warm has failed at its job.",
        .def = 1, .requires_cap = -1,
    },
    {
        .key = "therm_warn", .section = "system", .group = "Thermal", .type = KVM_VT_INT,
        .title = "Warm threshold",
        .help = "Above this the frame rate is halved. Measured on this board: 1080p MJPEG at "
                "full rate settles around 46 C in open air, so the default leaves plenty of "
                "room before anything is given up.",
        .min = 35, .max = 100, .def = 70, .requires_cap = -1,
        .unit = "°C",
        .visible_key = "therm_guard", .visible_val = 1,
    },
    {
        .key = "therm_stop", .section = "system", .group = "Thermal", .type = KVM_VT_INT,
        .title = "Hot threshold",
        .help = "Above this encoding stops until the chip cools. The ESP32 family is rated to "
                "85 C ambient and the die runs hotter than the air around it.",
        .min = 40, .max = 110, .def = 85, .requires_cap = -1,
        .unit = "°C",
        .visible_key = "therm_guard", .visible_val = 1,
    },

    {
        .key = "log_level", .section = "system", .group = "Console", .type = KVM_VT_ENUM,
        .title = "Log verbosity",
        .min = 0, .max = ENUM_MAX(s_log_choices), .def = 2, .choices = s_log_choices, .requires_cap = -1,
        .labels = s_log_labels,
    },
    /* Vibration on a phone. Read by the console only; the device keeps the
       values so every phone that signs in gets the same feel. */

    /* ---- status display ------------------------------------------------- */
    /* GC9A01 SPI pins (the I2C OLEDs need none - they share the capture bus).
     * Pins, so the console offers only free GPIOs; a restart re-attaches on the
     * new wiring. Defaults are a sane free set on the P4; set them to your board. */
};
/* clang-format on */

/*
 * The sections, in the order the console shows them. A section with no entry
 * here is not drawn at all, which is how storage_hidden and the JSON blobs stay
 * out of the way: they are edited from their own panels.
 */
/* clang-format off */
static const kvm_section_t s_sections[] = {
    {"video", "Video", "H.264 stream, JPEG snapshots, EDID, and screen OCR."},
    {"input", "Input", "Keyboard and pointer, as the target sees them."},
    {"usb", "USB", "What the target finds on its USB cable, and what fits on the port."},
    {"storage", "Virtual media", "Network virtual media offered to the target."},
    {"power", "Power", "Wake-on-LAN and the target serial console."},
    {"buttons", "Buttons", "Push buttons wired to the device, and what a press or a hold of each does."},
    {"network", "Network", "How the device is reached."},
    {"mqtt", "MQTT / Home Assistant", "Reporting to a home automation system."},
    {"notify", "Notifications", "Webhook and ntfy alerts sent by the device."},
    {"security", "Security", "Who may connect, and over what."},
    {"system", "System", "The clock, updates and logging."},
};
/* clang-format on */

const kvm_section_t *kvm_settings_sections(size_t *out_count)
{
    if (out_count) {
        *out_count = sizeof(s_sections) / sizeof(s_sections[0]);
    }
    return s_sections;
}

const kvm_setting_t *kvm_settings_table(size_t *out_count)
{
    if (out_count) {
        *out_count = sizeof(s_settings) / sizeof(s_settings[0]);
    }
    return s_settings;
}
