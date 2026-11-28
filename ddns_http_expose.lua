-- ddns_http_expose.lua  -  used by rule 1000310 in local-ddns.rules: HTTP Host of a tunnel / expose-localhost service (port 80)
-- All logic is in ddns_lib.lua, which must be in the same directory as this file.
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).
DDNS_MODE = "http"
DDNS_CATS = { expose = true }
local here = string.match(debug.getinfo(1, "S").source, "^@(.*[/\\])") or ""
dofile(here .. "ddns_lib.lua")
