local key = KEYS[1]
local nowMs = tonumber(ARGV[1])
local windowMs = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local nonce = ARGV[4]

local windowStart = nowMs - windowMs
redis.call('ZREMRANGEBYSCORE', key, '-inf', windowStart)

local count = redis.call('ZCARD', key)
if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local retryAfterMs = windowMs
  if #oldest >= 2 then
    local oldestScore = tonumber(oldest[2])
    if oldestScore ~= nil then
      retryAfterMs = math.max(1, (oldestScore + windowMs) - nowMs)
    end
  end
  return { 0, 0, math.ceil(retryAfterMs) }
end

redis.call('ZADD', key, nowMs, tostring(nowMs) .. ':' .. nonce)
redis.call('PEXPIRE', key, windowMs)

return { 1, limit - count - 1, windowMs }
