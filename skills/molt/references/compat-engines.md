# Game engines

## Godot

- The pack is read from the executable (trailer: pack size + `GDPC`) or
  from `<name>.pck` beside it, and written to `game.pck`.
- The engine version comes from the pack header; run it with the same
  Godot version: `godot --main-pack game.pck`.
- Declined for C# exports (`data_*` folder) and when native libraries
  (GDExtension, GodotSteam) sit next to the executable.

## LÖVE

- A fused game (`love.exe` with a ZIP appended) is written to `game.love`
  and run with `love`.
- Declined when Lua C modules (DLLs beyond LÖVE's own) are present.

## Unity, Unreal, GameMaker

Not convertible to a native build: the engine is compiled into the Windows
player. They run under Wine or Proton; the plan explains this in
`rejected`.
