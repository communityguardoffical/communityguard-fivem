local RESOURCE = GetCurrentResourceName()
local API_BASE = GetConvar('communityguard_api_base', 'https://communityguard.co.uk')
local GUILD_ID = GetConvar('communityguard_guild_id', '')
local API_KEY = GetConvar('communityguard_api_key', '')
local ACTION = string.lower(GetConvar('communityguard_action', 'deny'))
local REQUIRE_DISCORD = string.lower(GetConvar('communityguard_require_discord', 'true')) == 'true'
local FAIL_OPEN = string.lower(GetConvar('communityguard_fail_open', 'true')) == 'true'
local SHOW_REASON = string.lower(GetConvar('communityguard_show_reason', 'true')) == 'true'

local function log(level, message)
    print(('[CommunityGuard][%s] %s'):format(level, message))
end

local function getDiscordId(source)
    for _, identifier in ipairs(GetPlayerIdentifiers(source)) do
        local id = identifier:match('^discord:(%d+)$')
        if id then return id end
    end
    return nil
end

local function riskReason(data)
    local reasons = {}
    if data.globalBlacklist then reasons[#reasons + 1] = 'CommunityGuard global blacklist' end
    if data.localBlacklistInApiKeyGuild then reasons[#reasons + 1] = 'local community blacklist' end
    if data.threatIntelligence and data.threatIntelligence.listed then
        reasons[#reasons + 1] = ('threat intelligence (%s)'):format(data.threatIntelligence.category or 'listed')
    end
    if data.externalBlacklist and data.externalBlacklist.matched then
        reasons[#reasons + 1] = 'trusted external intelligence match'
    end
    return table.concat(reasons, ', ')
end

local function shouldBlock(data)
    if data.globalBlacklist then return true end
    if data.localBlacklistInApiKeyGuild then return true end
    if data.threatIntelligence and data.threatIntelligence.listed then
        local severity = string.lower(tostring(data.threatIntelligence.severity or ''))
        if severity == 'high' or severity == 'critical' or severity == 'hard' then return true end
    end
    if data.externalBlacklist and (data.externalBlacklist.hard or data.externalBlacklist.direct) then return true end
    return false
end

local function checkUser(discordId, cb)
    local url = ('%s/api/v1/users/%s'):format(API_BASE:gsub('/$', ''), discordId)
    PerformHttpRequest(url, function(status, body, headers)
        if status ~= 200 then
            return cb(false, nil, ('CommunityGuard API returned HTTP %s'):format(tostring(status)))
        end

        local ok, data = pcall(json.decode, body or '')
        if not ok or type(data) ~= 'table' then
            return cb(false, nil, 'CommunityGuard API returned invalid JSON')
        end

        cb(true, data, nil)
    end, 'GET', '', {
        ['Accept'] = 'application/json',
        ['X-API-Key'] = API_KEY,
        ['X-CommunityGuard-Guild-ID'] = GUILD_ID,
        ['User-Agent'] = ('CommunityGuard-FiveM/%s'):format(GetResourceMetadata(RESOURCE, 'version', 0) or '1.0.0')
    })
end

AddEventHandler('playerConnecting', function(playerName, setKickReason, deferrals)
    local src = source
    deferrals.defer()
    Wait(0)

    if GUILD_ID == '' or API_KEY == '' then
        log('ERROR', 'communityguard_guild_id or communityguard_api_key is missing. Configure both in server.cfg.')
        if FAIL_OPEN then
            deferrals.done()
        else
            deferrals.done('CommunityGuard protection is not configured correctly. Please contact this server\'s staff.')
        end
        return
    end

    local discordId = getDiscordId(src)
    if not discordId then
        if REQUIRE_DISCORD then
            log('WARN', ('Connection denied for %s: no Discord identifier was available.'):format(playerName or 'unknown'))
            deferrals.done('CommunityGuard requires Discord to be open and linked to FiveM before joining this server.')
        else
            deferrals.done()
        end
        return
    end

    deferrals.update('CommunityGuard is checking your security standing...')
    checkUser(discordId, function(ok, data, err)
        if not ok then
            log('WARN', ('Lookup failed for Discord %s: %s'):format(discordId, err or 'unknown error'))
            if FAIL_OPEN then
                deferrals.done()
            else
                deferrals.done('CommunityGuard could not complete your security check. Please try again shortly.')
            end
            return
        end

        local blocked = shouldBlock(data)
        if blocked and ACTION == 'deny' then
            local reason = riskReason(data)
            log('BLOCK', ('Denied %s (%s): %s'):format(playerName or 'unknown', discordId, reason ~= '' and reason or 'security match'))
            if SHOW_REASON and reason ~= '' then
                deferrals.done(('CommunityGuard blocked this connection: %s. If you believe this is incorrect, contact the server staff or CommunityGuard support.'):format(reason))
            else
                deferrals.done('CommunityGuard blocked this connection due to a security match. Please contact server staff if you believe this is incorrect.')
            end
            return
        end

        if blocked and ACTION == 'review' then
            log('REVIEW', ('Allowed %s (%s) with a review-required security match: %s'):format(playerName or 'unknown', discordId, riskReason(data)))
        else
            log('CLEAR', ('Allowed %s (%s). Reputation: %s'):format(playerName or 'unknown', discordId, tostring(data.effectiveReputation or data.reputation or 'unknown')))
        end
        deferrals.done()
    end)
end)

CreateThread(function()
    Wait(1000)
    log('INFO', 'Official CommunityGuard FiveM resource started.')
    log('INFO', ('API base: %s | Guild configured: %s | Action: %s | Require Discord: %s | Fail open: %s')
        :format(API_BASE, GUILD_ID ~= '' and 'yes' or 'no', ACTION, tostring(REQUIRE_DISCORD), tostring(FAIL_OPEN)))
    if API_KEY == '' then
        log('WARN', 'No API key configured. Create a community-scoped key in the CommunityGuard owner dashboard.')
    end
end)
