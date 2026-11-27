--[[
LuCI - Lua Configuration Interface - Internet access control

Copyright 2015,2016 Krzysztof Szuster.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

        http://www.apache.org/licenses/LICENSE-2.0

$Id$
]]--

-- ============================================================================
-- fw4 (OpenWrt 22.03+/23.05+ nftables) 适配版
--
-- 本插件的原理：把封禁规则作为 fw4 原生的 config rule 直接写进
-- /etc/config/firewall（CONFIG_FILE_RULES = "firewall"），保存后经
-- on_after_commit 重启 inetac 服务触发防火墙 reload。
--
-- 原版在 fw3(iptables) 时代留下的三个字段在 fw4 下全部失效：
--   1) src = '*'   —— fw4 没有 '*' 这个 zone，规则无法关联到任何区域，
--                     fw4 编译时直接跳过/报错；
--   2) proto = '0' —— fw3 里 0 表示"所有协议"，fw4 把它当成 IP 协议号 0
--                     (HOPOPT) 编译成 `meta l4proto ip`，真实流量永远
--                     匹配不上（nft 里 counter 恒为 0）；
--   3) extra = '--kerneltz' —— iptables -m time 的参数，fw4 没有对应
--                     选项，只能被忽略（还会打印警告）。
-- 本版改动：
--   src  '*' → 'lan'  （fw4 必须是真实 zone；guest 网络需另建规则）
--   proto '0' → 'all' （fw4 表示所有协议的正确写法）
--   删除 extra        （fw4 的时间匹配本来就按内核本地时区执行）
--   在 ac_enabled 的 write 回调里恢复对这四个字段的落盘归一化——
--   这样已存在的旧规则（src='*' 等）在页面上保存一次后即被修正。
-- ============================================================================


local CONFIG_FILE_RULES = "firewall"
local CONFIG_FILE_AC    = "access_control"
-- fw4 的 weekdays 选项接受小写星期名（fw4 内部统一转小写比对），保持不动，
-- 兼容已存在配置里的 'mon tue' 写法
local Days = {'mon','tue','wed','thu','fri','sat','sun'}
local Days1 = translate('MTWTFSS')
local mr, ma, o

-- 工具函数：判断"通行证(ticket)"是否已过期（按分钟精度比较时间戳）
local function time_elapsed (tend)
    local now = math.floor (os.time() / 60)  --  [min]
    return now > math.floor (tonumber (tend) / 60)
end


local ma = Map(CONFIG_FILE_AC, translate("Internet Access Control"),
    translate("Access Control allows you to manage Internet access for specific local hosts.<br/>\
       Each rule defines when a device should be blocked from having Internet access. The rules may be active permanently or during certain times of the day.<br/>\
       The rules may also be restricted to specific days of the week.<br/>\
       Any device that is blocked may obtain a ticket suspending the restriction for a specified time."))
if CONFIG_FILE_AC==CONFIG_FILE_RULES then
    mr = ma
else
    mr = Map(CONFIG_FILE_RULES)
end

-- 保存任意一页后重启 inetac 服务（该服务的职责是触发 firewall reload，
-- 让刚写进 firewall 配置的规则被 fw4 重新编译加载）
function mr.on_after_commit (self)
    os.execute ("/etc/init.d/inetac restart >/dev/null 2>/dev/null")
end

--=============================================================================================
--  General section
--  全局开关 + 通行证时长设置（存在 access_control 配置的 general 段）

local s_gen = ma:section(NamedSection, "general", "access_control", translate("General settings"))
    local o_global_enable = s_gen:option(Flag, "enabled", translate("Enabled"),
        translate ("Must be set to enable the internet access blocking"))
        o_global_enable.rmempty = false
    local o_ticket = s_gen:option(Value, "ticket", translate("Ticket time [min]"),
              translate("Time granted when a ticket is issued"))
        o_ticket.datatype = "uinteger"
        o_ticket.default = 60

--=============================================================================================
-- Rule table section
-- 规则列表：注意本插件的规则实体存放在 firewall 配置里（黑名单模型：
-- 命中 MAC 在指定时段内 REJECT），下面这些 defaults 会在"新建规则"时
-- 作为隐藏字段写入 firewall 配置 —— 这里正是 fw4 兼容性的关键修改点。

local s_rule = mr:section(TypedSection, "rule", translate("Client Rules"))
    s_rule.addremove = true
    s_rule.anonymous = true
--    s_rule.sortable  = true
    s_rule.template = "cbi/tblsection"
    -- hidden option
    s_rule.defaults.ac_suspend = nil
    -- hidden, constant options
    -- 以下隐藏字段会随新建规则一起写进 /etc/config/firewall，
    -- 必须是 fw4 能正确编译的值：
    s_rule.defaults.enabled = "0"
    -- fw3 时代的 '*'（任意本地区域）在 fw4 里不是合法 zone，
    -- 必须写成真实存在的区域；有 guest 网络的需再单独建一条 guest 规则
    s_rule.defaults.src     = "lan"
    s_rule.defaults.dest    = "wan"
    s_rule.defaults.target  = "REJECT"
    -- fw3 用 '0' 表示"所有协议"；fw4 里必须写 'all'，
    -- 否则被编译成 meta l4proto ip（IP协议号0），永不匹配
    s_rule.defaults.proto    = "all"
    -- 原 "--kerneltz" 是 iptables -m time 的参数，fw4 无此选项，
    -- fw4 的 start_time/stop_time 本身就按路由器本地时区（内核时区）生效，
    -- 直接删除，避免 fw4 输出 "Unrecognized option" 警告

    -- 只显示带 ac_enabled 标记的规则（即本插件创建的，不碰其他防火墙规则）
    s_rule.filter = function (self, section)
              return self.map:get (section, "ac_enabled") ~= nil
    end

-----------------------------------------------------------

    o = s_rule:option(Flag, "ac_enabled", translate("Enabled"))
        o.default = '1'
        o.rmempty  = false

        -- 修正 "enabled" 与 "ac_suspend" 字段，并写回 weekdays（星期）
        function o.write(self, section, value)
            wd_write (self, section)

            local key = o_global_enable:cbid (o_global_enable.section.section)
            --  "cbid.access_control.general.enabled"
            local enable = (o_global_enable.map:formvalue (key)=='1') and (value=='1')
            if not enable then  --  disabled rule => clear ticket, if any
                self.map:del(section, "ac_suspend")
            else  -- check ticket
                local ac_susp = self.map:get(section, "ac_suspend")
                if ac_susp then
                    if time_elapsed (ac_susp) then
                        self.map:del (section, "ac_suspend")
                        ac_susp = nil
                    end
                end
                if ac_susp then  --  ticked issued => temporarily disable rule
                    enable = false
                end
            end

            self.map:set(section, "enabled", enable and '1' or '0')

            -- [fw4 适配] 每次保存时把 fw3 遗留字段归一化为 fw4 合法值。
            -- defaults 只在"新建 section"时生效，已存在的旧规则
            -- （src='*' / proto='0' / extra='--kerneltz'）不会被 defaults
            -- 覆盖，所以必须在 write 回调里强制重写，用户在页面上
            -- 勾选/保存一次即可完成老规则的现场迁移。
            self.map:set(section, "src",   "lan")
            self.map:set(section, "dest",  "wan")
            self.map:set(section, "target", "REJECT")
            self.map:set(section, "proto", "all")
            self.map:del(section, "extra")   -- fw4 无此选项，删除遗留值
            return Flag.write(self, section, value)
        end

-----------------------------------------------------------
    s_rule:option(Value, "name", translate("Description"))

-----------------------------------------------------------
     o = s_rule:option(Value, "src_mac", translate("MAC address"))
        o.rmempty = false
        o.datatype = "macaddr"
        luci.sys.net.mac_hints(function(mac, name)
            o:value(mac, "%s (%s)" %{ mac, name })
        end)

-----------------------------------------------------------
    -- 时间格式校验：只允许 HH:MM（fw4 的 start_time/stop_time 接受该格式）
    function validate_time(self, value, section)
        local hh, mm
        hh,mm = string.match (value, "^(%d?%d):(%d%d)$")
        hh = tonumber (hh)
        mm = tonumber (mm)
        if hh and mm and hh <= 23 and mm <= 59 then
            return value
        else
            return nil, translate("Time value must be HH:MM or empty")
        end
    end

    o = s_rule:option(Value, "start_time", translate("Start time"))
        o.rmempty = true  -- do not validae blank
        o.validate = validate_time
        o.size = 5
    o = s_rule:option(Value, "stop_time", translate("End time"))
        o.rmempty = true  -- do not validae blank
        o.validate = validate_time
        o.size = 5

-----------------------------------------------------------
    -- 7 个星期勾选框：不从独立字段读，而是解析 weekdays 列表
    -- （'mon tue ...'，fw4 weekdays 选项的合法格式），勾选结果也
    -- 统一回写进 weekdays，所以旧配置能无缝读取
    function make_day (nday)
        local day = Days[nday]
        local label = Days1:sub (nday,nday)
        if nday==7 then
            label = '<font color="red">'..label..'</font>'
        end
        local o = s_rule:option(Flag, day, label)
        o.rmempty = false  --  always call write

        -- read from weekdays actually
        function o.cfgvalue (self, section)
            local days = self.map:get (section, "weekdays")
            if days==nil then
                return '1'
            end
            return string.find (days, day) and '1' or '0'
        end

        --  prevent saveing option in config file
        function o.write(self, section, value)
            self.map:del (section, self.option)
        end
    end

    for i=1,7 do
        make_day (i)
    end

    -- 把 7 个勾选框汇总成 weekdays 字符串写回规则（fw4 按文件顺序
    -- 匹配，weekdays 与 start_time/stop_time 一起构成时间窗口）
    -- 全部勾选 = 不限星期，写入空串
    function wd_write(self, section)
        local value=''
        local cnt=0
        for _,day in ipairs (Days) do
            local key = "cbid."..self.map.config.."."..section.."."..day
            if mr:formvalue(key) then
                value = value..' '..day
                cnt = cnt+1
            end
        end
        if cnt==7  then  --all days means no filtering
            value = ''
        end
        self.map:set(section, "weekdays", value)
    end

-----------------------------------------------------------
    -- "通行证"按钮：给被封设备临时放行 ticket 分钟
    -- 实现方式是把 enabled 置 0（fw4 的 enabled 开关，合法），
    -- 到期时间戳记在 ac_suspend 里，页面上过期自动恢复
    o = s_rule:option(Button, "_ticket", translate("Ticket"))
        o:depends ("ac_enabled", "1")

        function o.cfgvalue(self, section)
            local ac_susp = self.map:get(section, "ac_suspend")
            if ac_susp then
                if time_elapsed (ac_susp) then
                    self.map:del (section, "ac_suspend")
                    ac_susp = nil
                else
                    local tend = os.date ("%H:%M", ac_susp)
                    self.inputtitle = tend.."\n"
                    self.inputtitle = self.inputtitle..translate("Cancel")
                    self.inputstyle = 'remove'
                end
            end
            if not ac_susp then
                self.inputtitle = translate("Issue")
                self.inputstyle = 'add'
            end
        end

        function o.write(self, section, value)
            local ac_susp = self.map:get(section, "ac_suspend")
--            local key = o_ticket:cbid (o_ticket.section.section)
--            local t = o_ticket.map:formvalue (key)
            local t = o_ticket.map:get (o_ticket.section.section, o_ticket.option)  --  "general", "ticket"
            t =  tonumber (t) * 60  --  to seconds
            if ac_susp then
--                ac_susp = ac_susp + t
                ac_susp = ""
            else
                ac_susp = os.time() + t
            end
            self.map:set(section, "ac_suspend", ac_susp)
        end

--========================================================================================================

if CONFIG_FILE_AC==CONFIG_FILE_RULES then
  return ma
else
  return ma, mr
end
