-- ddns_sni_expose.lua  -  used by rule 1000309 in local-ddns.rules: TLS server name of a tunnel / expose-localhost service (port 443)
-- All logic is in ddns_lib.lua, which must be in the same directory as this file.
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).
DDNS_MODE = "sni"
DDNS_CATS = { expose = true }
local here = string.match(debug.getinfo(1, "S").source, "^@(.*[/\\])") or ""
dofile(here .. "ddns_lib.lua")
