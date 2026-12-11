# Mixed reality

On the Quest 3 you work in the SOC room while seeing the room you are in. You decide how much of it shows through, how transparent the windows are, and where they sit.

![Mixed reality controls in the desktop preview](img/visual/after-9-view-panel.png)

*Desktop preview. The grey room stands in for passthrough, which only the headset has.*

## Open the controls

| Input | How |
|---|---|
| Hands | Turn your left palm toward your face, then pinch **Mixed reality** |
| Controllers | Squeeze the left grip, then press **Mixed reality** |
| Desktop | Press **V**. **R** recentres. |

The panel opens about 55 cm in front of you and is always drawn on top of the windows.

## Controls

| Control | Effect |
|---|---|
| **Immersion** (0 to 100%) | How much of your real room is covered. At 0% (default) you see your room with the windows floating in it. At 100% the room is fully virtual. |
| **All windows** (10 to 100%) | Opacity of every window |
| **Alert wall**, **Entity graph**, **Detail panel**, **Header** (10 to 100%) | Opacity of one window, multiplied by the global value |
| **Room** | Full size: wall 2 m away, panels at 1.6 m |
| **Desk** | Everything at 55% scale and a little lower, within arm's reach |
| **Recenter** | Puts the room in front of you at eye height. Use it after sitting down or turning around. |
| **Place** (headset only) | Look at a real wall or table and pinch to put the triage wall there. **Cancel** stops. |
| **Effects** | Low, Medium, High or Auto |
| **Reduce motion** | Removes breathing and parallax effects |
| **Text size** | 100% to 200%. The wall shows fewer columns as text grows. |
| **Font** | Sans, Legible or Mono |

Window opacity never goes below 10%.

## How it works

- **Workspace.** The wall, graph, detail panel and header belong to one group. Room, Desk, Recenter and Place move that group.
- **Passthrough.** The session is `immersive-ar` with a transparent canvas. The headset composes its camera view behind it. The page never receives camera images.
- **Immersion** is a dark sphere around you whose opacity is the immersion value. On headsets without passthrough it stays at 100%.
- **Surface placement** uses the optional WebXR `hit-test` feature. If the browser does not grant it, **Place** stays disabled.
- When a session starts, the room is recentred on the first frame, so it starts in front of you whether you sit or stand.

## What is remembered

Immersion, opacity, layout, effects, motion, text size and font are saved per headset.

Where you placed the room is not saved, because the WebXR floor origin changes every session.

## Limits

- Text over a bright or busy room is harder to read below about 60% opacity. Raising immersion to 10 to 30% dims the room behind the windows and helps.
- **Place** works best after **Settings > Physical space > Space setup** on the Quest. Without it, hit-test may find only the floor.
- The desktop preview has no passthrough. It draws a stand-in room to check transparency.
