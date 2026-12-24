local gate_cookies = {
    ["__Host-ech_gate"] = true,
    ["__Host-ech_gate_flow"] = true,
    ["__Host-ech_gate_client"] = true,
    ["__Host-ech_gate_verified"] = true,
    ["__Host-ech_gate_verified_client"] = true,
}

local function strip_gate_cookies(txn)
    local cookies = txn.http:req_get_headers()["cookie"]
    if not cookies then
        return
    end
    txn.http:req_del_header("cookie")
    for index = 0, #cookies do
        local header = cookies[index]
        if header then
            local keep = {}
            for entry in header:gmatch("[^;]+") do
                local name = entry:match("^%s*([^%s=]+)%s*=")
                if not gate_cookies[name] then
                    keep[#keep + 1] = entry:match("^%s*(.-)%s*$")
                end
            end
            if #keep > 0 then
                txn.http:req_add_header("cookie", table.concat(keep, "; "))
            end
        end
    end
end

local function cors(txn, headers)
    local origin = txn.f:req_hdr("origin")
    if not origin then
        return false
    end
    if not origin:match("^https://") then
        local authority = origin:match("^http://([^/]+)$")
        local host = authority and authority:gsub(":%d+$", "")
        if host ~= "localhost" and host ~= "127.0.0.1" and host ~= "[::1]" then
            return false
        end
    end
    headers["access-control-allow-origin"] = { origin }
    headers["access-control-allow-credentials"] = { "true" }
    headers["vary"] = { "Origin" }
    return true
end

local function preflight(txn)
    local method = txn.f:req_hdr("access-control-request-method")
    local headers = { ["cache-control"] = { "no-store" } }
    if not method or not cors(txn, headers) then
        return
    end
    headers["access-control-allow-methods"] = { method }
    headers["vary"] = { "Origin, Access-Control-Request-Method, Access-Control-Request-Headers" }
    local requested = txn.f:req_hdr("access-control-request-headers")
    if requested then
        headers["access-control-allow-headers"] = { requested }
    end
    txn:done(txn:reply({ status = 204, headers = headers }))
end

local function forward(txn, gate_authorization, proof, forward_unverified)
    strip_gate_cookies(txn)
    if gate_authorization then
        txn.http:req_del_header("authorization")
    end
    if proof then
        txn.http:req_set_header("x-ech-gate-verification", proof)
    elseif forward_unverified then
        txn.http:req_set_header("x-ech-gate-denied", "true")
    end
    txn:set_var("txn.ech_gate_forward", true)
end

local function authorize(txn, endpoint, audience, verification_host)
    local forward_unverified = txn:get_var("txn.ech_gate_forward_unverified")
    local authorization = txn.f:req_hdr("authorization")
    local gate_authorization = authorization and authorization:match("^EchGate ")
    if forward_unverified and not gate_authorization then
        forward(txn, gate_authorization, nil, forward_unverified)
        return
    end
    local headers = {
        ["x-ech-gate-host"] = { txn.sf:req_hdr("host") },
        ["x-ech-gate-verification-host"] = { verification_host },
        ["x-ech-gate-audience"] = { audience },
        ["x-ech-gate-client-ip"] = { txn.sf:src() },
        ["x-ech-gate-path"] = { txn.sf:pathq() },
        ["x-ech-gate-method"] = { txn.sf:method() },
    }
    if gate_authorization then
        headers["authorization"] = { authorization }
    end
    local origin = txn.f:req_hdr("origin")
    if origin then
        headers["origin"] = { origin }
    end
    local mode = txn.f:req_hdr("sec-fetch-mode")
    if mode then
        headers["x-ech-gate-mode"] = { mode }
    end
    local client = core.httpclient()
    local response = client:get({ url = endpoint, headers = headers, timeout = 2000 })
    local status = response and response.status
    if status == 204 or forward_unverified then
        local verification = status == 204 and response.headers["x-ech-gate-verification"]
        local proof = verification and (verification[0] or verification[1])
        forward(txn, gate_authorization, proof, forward_unverified)
        return
    end
    if response and response.status == 303 and response.headers["location"] then
        txn:done(txn:reply({
            status = 303,
            headers = {
                ["location"] = response.headers["location"],
                ["set-cookie"] = response.headers["set-cookie"],
                ["cache-control"] = { "no-store" },
                ["referrer-policy"] = { "no-referrer" },
            },
        }))
        return
    end
    if status ~= 400 and status ~= 403 then
        status = 503
    end
    local reply_headers = { ["cache-control"] = { "no-store" }, ["content-type"] = { "text/plain" } }
    cors(txn, reply_headers)
    if status == 403 then
        reply_headers["x-ech-gate"] = { "required" }
        reply_headers["access-control-expose-headers"] = { "X-Ech-Gate" }
    end
    txn:done(txn:reply({
        status = status,
        headers = reply_headers,
        body = status == 403 and "Verify access before using this relay."
            or status == 400 and "Invalid access request."
            or "Access verification is temporarily unavailable.",
    }))
end

core.register_action("ech_gate_preflight", { "http-req" }, preflight, 0)
core.register_action("ech_gate_authorize", { "http-req" }, authorize, 3)
