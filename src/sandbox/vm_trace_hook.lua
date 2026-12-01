herelocal trace = {}
local depth = 0

local function hook(event, line)
    if event == "call" then
        depth = depth + 1
        local info = debug.getinfo(2, "nS")
        table.insert(trace, {
            t = "call",
            name = info.name or "?",
            source = info.short_src,
            line = line,
            depth = depth,
        })
    elseif event == "return" then
        depth = depth - 1
    elseif event == "line" then
        table.insert(trace, {
            t = "line",
            source = debug.getinfo(2, "S").short_src,
            line = line,
            depth = depth,
        })
    end
end

debug.sethook(hook, "crl")

return {
    get_trace = function() return trace end,
}
