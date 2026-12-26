-- Generic Lua software license check example.
-- Requires LuaSocket + LuaSec + a JSON library (for example, dkjson).
-- This checks a license only; it does not interact with PUBG or modify gameplay.

local https = require("ssl.https")
local ltn12 = require("ltn12")
local json = require("dkjson")

local API_URL = "https://YOUR-SERVICE.onrender.com/api/verify"
local PRODUCT = "LUA-SCRIPT"

local function verify_license(user_key, device_id)
    local response = {}
    local body = json.encode({
        key = user_key,
        product = PRODUCT,
        device_id = device_id
    })

    local _, code = https.request{
        url = API_URL,
        method = "POST",
        headers = {
            ["Content-Type"] = "application/json",
            ["Content-Length"] = tostring(#body)
        },
        source = ltn12.source.string(body),
        sink = ltn12.sink.table(response),
        timeout = 15
    }

    local raw = table.concat(response)
    local data = json.decode(raw)

    if tonumber(code) == 200 and data and data.status == true then
        return true, data.data
    end

    return false, (data and data.message) or "License verification failed"
end

-- Example:
-- local ok, info = verify_license("YOUR-KEY", "YOUR-APP-DEVICE-ID")
-- if not ok then
--     print("License error: " .. tostring(info))
--     return
-- end
-- print("License accepted")
