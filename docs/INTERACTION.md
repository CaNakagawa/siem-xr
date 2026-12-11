# Using the room

Hands, controllers and the mouse all go through the same code (`apps/xr/src/gestures.js`). In the headset, a pinch or trigger press starts an action and releasing it ends it. On the desktop, the left mouse button does the same.

![Menu in the desktop room](img/visual/after-7-menu-normal-disabled.png)

## Gestures

| Gesture | Hands | Controllers | Desktop | Effect |
|---|---|---|---|---|
| Select | Point and pinch briefly | Point and pull the trigger | Click | Opens an alert, or highlights a node's neighbours. On empty space, clears the selection. |
| Press a button | Touch it with your index fingertip | Not available | Click | Works on menus, panels, cards, keyboards and graph nodes |
| Carry a card | Pinch a card and move | Hold the trigger on it | Drag | The card stays where you release it |
| Throw a card | Release while moving fast | Same with the trigger | Drag and release fast | Right or up: **Escalate…**. Left: **Take it**. Down: **Close…**. While you carry a card, the four directions are labelled around it. |
| Move a window | Pinch its title bar or edge, or hold a pinch still on it for half a second | Hold the trigger on it | Drag | The window turns to face you |
| Move a window by its floor area | Pinch-drag the dashed outline on the floor under it | Same | Drag | The window slides across the room |
| Resize a window | Pull its lower-right corner handle | Same | Drag the handle, or scroll | 0.4x to 3x |
| Scale and turn | Pinch with both hands and pull apart or rotate | Hold both triggers | Scroll (Shift + scroll turns the graph) | Scales the window you used last |
| Move one node | Pinch a node and move | Hold the trigger on it | Drag | The node stays there until **Reset** |
| Pin a window | Tap the pin in its corner | Same | Click | The window stays put until you unpin it |
| Back / forward | Swipe the right hand right-to-left (back) or the left hand left-to-right (forward), without pinching | Not available | Arrow keys | Closes a menu, steps back, or changes page |
| Page the wall | Pinch empty space and swipe sideways | Same | Arrow keys, Page Up / Down | Next or previous 24 cards |
| Recenter | Pinch twice quickly on empty space | Same | Double-click, or **R** | Puts the room in front of you |
| Menu | Turn your left palm toward your face | Squeeze the left grip | **M** | Opens the menu |
| Mixed reality panel | From the menu | From the menu | **V** | See [MIXED_REALITY.md](MIXED_REALITY.md) |
| Hunt mode | From the menu or the hunt panel | Same | **H** opens and closes it; Esc leaves | See [HUNTING.md](HUNTING.md) |
| Undo | Menu > **Undo** | Same | Ctrl+Z | Restores the previous status |
| Clear selection | Pinch empty space | Trigger on empty space | Click empty space, or Esc | |

On the desktop, selecting a card opens an inspector. The triage buttons (**Take it**, **Escalate…**, **Close…**, **Undo**) and **Investigate ▶** come first, then the time, the rule, a plain-language **MEANS** line and the entities. Close it with **Return to the queue** or Esc. What an action did shows for a few seconds at the bottom of the window; click the message to dismiss it.

Undo waits for the gateway to confirm. If someone else changed the alert in the meantime, the current status is shown instead.

## The menu

The menu shows only what this headset may use. In the default `v1` profile there is no AI or voice. The remote desktop and shell appear only on devices paired with `--rdp` or `--shell`.

| Page | Buttons |
|---|---|
| Basic | Severity filter (All, High+, Critical), show or hide closed alerts, Undo, Reset, pages, Hunt mode, Cases, Mixed reality, and when allowed Remote desktop, Hunt shell and Keyboard |
| More | Hide or show alerts, Constellation 360, Performance, Wrist dials, Floor areas, Save layout, Original layout, and in the `lab` profile Voice and AI assistant |

**Exit room** ends the immersive session and returns to the browser page. **Enter mixed reality** brings you back with the same layout.

The first time a headset enters the room, a short guide asks you to open an alert, run a hunt and set a status. **Skip guide** ends it.

## Source tabs

Above the header there is an **ALL** tab and one tab per configured source (ELASTIC, SPLUNK, WAZUH, SENTINEL, OTHERS). The wall and the graph follow the selected tab. Each tab shows its open alerts and a dot for its connector: green ok, red error, grey waiting.

The labelled example alerts appear only in training mode, under their own EXAMPLES tab.

## Constellation 360

**Constellation 360**, above the graph or in the menu, spreads every indicator on a sphere around you, most severe in front. Tap **Back to the graph** to return.

## Wrist dials

An option for precise choices without pointing. Turn it on in the menu (**Wrist dials**). A ring appears around each tracked wrist.

| Gesture | Effect |
|---|---|
| Turn the right wrist | Moves the focus to the next or previous item in the window you are looking at |
| Turn the left wrist clockwise | Opens the focused item's menu |
| Turn the left wrist counter-clockwise | Closes the menu or clears the selection |
| Quick fist, right hand | Selects the focused item |
| Quick fist, left hand | Back |
| Hold the right fist on an item | Grabs it. Bring your hands together to pull it closer, apart to push it away. Open the hand to leave it there. |

Pinch, touch and the pointer keep working alongside the dials.

## Triage

**Triage this alert**, in an alert's indicators panel, collects context in one tap instead of one hunt at a time.

- For a device: profile, sessions, sign-ins, processes, connections and alerts.
- For a user: sign-ins, hosts used, processes and alerts.
- For an address, hash, domain or process: where it was seen and its alerts.

The most useful facts come first, in white:

- for a device, its IP address and its open sessions (users whose last event in the window is a sign-in);
- for a user, the last three sign-ins, the devices used, and failed sign-ins with their source addresses.

The first line names every source and search used. A source that did not answer is named. Reputation services are never called by triage. In a case, each triage becomes a journal entry.

## Playbooks

Selecting an alert offers a matching playbook under its indicators. The panel then shows one step at a time. See [PLAYBOOKS.md](PLAYBOOKS.md).

## What each headset remembers

Window positions, sizes, pins, the graph layout, added or removed indicators and dragged nodes are kept in the browser's local storage. Each headset has its own layout.

**Save layout** stores the current layout on the gateway as the default for every headset. After that, **Reset** returns to the saved layout, and **Original layout** returns to the built-in one. Only a `lead` can save the default.

View settings (immersion, opacity, text size, effects) stay per headset.

## Mode and settings

After pairing, the web page toolbar has **Mode** and **Settings**. Both are saved in that browser only and cleared at sign-out.

- **Mode:** Normal shows live alerts only. Training adds the labelled example alerts and replays the first-run guide.
- **Settings:** mode, language (English or Português (Brasil)), severity colours (default, colour-blind safe, high contrast), text size (it also enlarges the room's cards, panels and labels), starting tab, severity floor, reset the layout, replay the guide.

## Voice

Voice control is off by default and only exists in the `lab` profile, because the browser may send the audio to its vendor's speech service. It understands fixed phrases in English and Portuguese, such as "back", "hunt mode", "recenter", "cases", "undo" and "stop listening". Anything else is ignored.

## Performance readout

Menu > **Performance** shows frame rate (green at 72 fps or more, amber at 60 to 71, red below 60), the worst recent frame, draw calls, triangles and the effects level.

## Verdicts and the triage log

**Close…** asks for a verdict (false positive, benign, true positive) and then a ready-made reason. **Escalate…** asks for a reason. Nothing has to be typed, and either step can be left for later. Every status change goes to the gateway's triage log with a copy of the alert as it was seen. **Triage log** in the web page's toolbar lists every change and those that still need a verdict or a reason; the analyst who made a change, or a lead, can complete it there. Notes stay out of the audit log.

Repeats of one rule on one host share a card with "×N"; a status change on that card, and its Undo, apply to every alert in it. Each card names who took it, and the header shows how long the oldest untaken alert has waited.

## Shared room

Every headset paired to the same gateway reports its mode, selected alert and open case. The header lists the others, and a toast tells you when someone opens your case or looks at your alert. Positions are not shared.

If the immersive session stays hidden for 5 minutes, the remote desktop and the shell close.

## Throw safety

Throwing is quick, so it is easy to do by accident. To limit the damage:

- statuses stay on the gateway and never reach the SIEM;
- every change is audited;
- the header names the change, and **Undo** keeps the last 20;
- the speed threshold is high enough that carrying a card does not throw it;
- while a card is carried, its throw directions are labelled around it;
- a throw down or up asks for the verdict and reason, like the **Close…** and **Escalate…** buttons, with "later" and Cancel.

No gesture can trigger a response action.

## Tuning

Gesture thresholds are in `apps/xr/src/gestures.js`, `interaction-rules.js`, `swipe.js` and `dial.js`. They are starting values. Adjust them if gestures feel too sensitive or too slow on your headset.
