-- ddns_http.lua  -  used by rule 1000308 in local-ddns.rules: HTTP Host of a public or vendor DDNS host (port 80)
-- All logic is in ddns_lib.lua, which must be in the same directory as this file.
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).
DDNS_MODE = "http"
DDNS_CATS = { ddns = true, device = true }
local here = string.match(debug.getinfo(1, "S").source, "^@(.*[/\\])") or ""
dofile(here .. "ddns_lib.lua")
