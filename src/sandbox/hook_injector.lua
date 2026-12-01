local trace = {}
local original_loadstring = loadstring
local original_load = load

local function record(event_type, payload)
    table.insert(trace, {
        t = event_type,
        p = payload or {},
        ts = os.clock(),
    })
end

local function make_proxy(original_table, name)
    return setmetatable({}, {
        __index = function(_, key)
            local value = original_table[key]
            if type(value) == "function" then
                return function(...)
                    record("call", {
                        name = name,
                        key = tostring(key),
                    })
                    return value(...)
                end
            end
            return value
        end,
        __newindex = function(_, key, value)
            record("set", {
                name = name,
                key = tostring(key),
                vtype = type(value),
            })
            original_table[key] = value
        end,
    })
end

local function hooked_loadstring(src, chunkname)
    record("loadstring", {
        len = type(src) == "string" and #src or 0,
        chunkname = chunkname or "?",
    })
    return original_loadstring(src, chunkname)
end

local function hooked_load(chunk, chunkname)
    record("load", {
        len = type(chunk) == "string" and #chunk or 0,
        chunkname = chunkname or "?",
    })
    return original_load(chunk, chunkname)
end

if original_loadstring then _G.loadstring = hooked_loadstring end
if original_load then _G.load = hooked_load end

return {
    record = record,
    get_trace = function() return trace end,
    make_proxy = make_proxy,
    dump = function()
        local out = {}
        for _, e in ipairs(trace) do
            local parts = {}
            for k, v in pairs(e.p) do
                if type(v) == "string" then
                    table.insert(parts, string.format('"%s":"%s"', k, v))
                else
                    table.insert(parts, string.format('"%s":%s', k, tostring(v)))
                end
            end
            table.insert(out, string.format(
                '{"t":"%s","p":{%s},"ts":%.6f}',
                e.t,
                table.concat(parts, ","),
                e.ts
            ))
        end
        return "[" .. table.concat(out, ",") .. "]"
    end,
}
