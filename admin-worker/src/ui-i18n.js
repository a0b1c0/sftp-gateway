/**
 * Bilingual business dictionary (zh / en), humanizers, delivery templates,
 * and plain-language API error translator for SFTP Gateway Admin Console.
 *
 * Pure JS, zero external dependencies, strict-CSP safe.
 */

export const I18N_DICT = {
  zh: {
    // Brand & Global Chrome
    "app.title": "SFTP / FTP 网关控制台",
    "app.loginTitle": "登录 · SFTP / FTP 网关控制台",
    "brand.title": "File Gateway",
    "brand.sub": "合作方文件传输平台",
    "lang.switchLabel": "EN",
    "lang.switchAria": "切换为英文界面",
    "nav.menuOpen": "打开导航菜单",
    "nav.menuClose": "关闭导航菜单",
    "nav.aria": "主工作区导航",
    "nav.groupBusiness": "业务运营",
    "nav.groupSystem": "安全与系统",
    "nav.systemControls": "系统控制",

    // Connection Status (real dynamic state)
    "conn.connecting": "正在连接后台...",
    "conn.ok": "服务运行正常",
    "conn.error": "连接异常，请重试",
    "conn.retrying": "正在重新同步...",
    "conn.storagePrefix": "内部存储根路径",

    // Topbar & Common Actions
    "btn.refresh": "刷新",
    "btn.refreshing": "刷新中...",
    "btn.logout": "退出登录",
    "btn.loggingOut": "正在退出...",
    "btn.save": "保存",
    "btn.saving": "保存中...",
    "btn.cancel": "取消",
    "btn.close": "关闭",
    "btn.confirm": "确认",
    "btn.edit": "编辑",
    "btn.delete": "删除",
    "btn.manage": "管理",
    "btn.view": "查看详情",
    "btn.copy": "复制",
    "btn.copyConn": "复制连接",
    "btn.retry": "重试",
    "btn.enable": "启用",
    "btn.disable": "停用",
    "btn.show": "显示",
    "btn.hide": "隐藏",
    "btn.generate": "重新生成",
    "btn.genPass": "随机强密码",
    "btn.done": "完成",
    "btn.reset": "重置筛选",
    "btn.dismiss": "关闭提示",

    // Common States & Labels
    "common.enabled": "已启用",
    "common.disabled": "已停用",
    "common.active": "生效中",
    "common.expired": "已到期",
    "common.all": "全部",
    "common.none": "无",
    "common.unknown": "未知",
    "common.optional": "可选",
    "common.required": "必填",
    "common.loading": "加载中...",
    "common.advanced": "高级设置（可选展开）",
    "common.copied": "已复制到剪贴板",
    "common.copyFailed": "复制失败，请手动选中复制",
    "common.dataRefreshed": "已刷新当前数据",
    "common.saved": "保存成功",
    "common.deleted": "已删除",
    "common.updated": "已更新",
    "common.sessionExpired": "登录状态已过期，正在返回登录页...",
    "common.logoutFailed": "退出登录未成功，请重试以防止会话残留：{reason}",
    "common.loadFailed": "数据加载失败：{reason}",
    "common.actionFailed": "操作未成功：{reason}",

    // Pagination
    "pager.perPage": "每页",
    "pager.items": "{n} 条",
    "pager.info": "第 {page} / {totalPages} 页 · 共 {total} 条",
    "pager.first": "首页",
    "pager.prev": "上一页",
    "pager.next": "下一页",
    "pager.last": "末页",

    // Login Page
    "login.heading": "文件传输网关控制台",
    "login.subPasskey": "推荐使用本机指纹 / 面容一键登录，也可使用管理员账号密码。",
    "login.subPassword": "请输入管理员账号与密码登录，进入后可在「系统设置」绑定免密指纹登录。",
    "login.passkeyBtn": "使用指纹 / 面容免密登录",
    "login.passkeyWaiting": "请在设备弹窗中确认指纹或面容...",
    "login.passkeyUnsupported": "当前浏览器不支持免密生物识别登录，请改用账号密码。",
    "login.passkeyNoCred": "未获取到本机免密凭证，请重试或改用密码登录。",
    "login.passkeyFailed": "免密登录未成功：{reason}",
    "login.orDivider": "或使用管理员账号密码",
    "login.userLabel": "管理员账号",
    "login.userPh": "请输入管理员账号",
    "login.passLabel": "管理员密码",
    "login.passPh": "请输入管理员密码",
    "login.submitBtn": "登录控制台",
    "login.submitting": "正在验证...",
    "login.failed": "登录未成功：{reason}",
    "login.securitySummary": "登录安全保护说明",
    "login.securityDetail": "本后台采用加密安全会话保护并仅限同源访问，连续多次输错密码将触发临时访问保护，防止暴力破解。",

    // 4 Workspaces & Sub-tabs
    "ws.partners": "合作方接入",
    "ws.transfers": "自动收发",
    "ws.security": "安全与记录",
    "ws.settings": "系统设置",

    "sub.partners-accounts": "合作方账号",
    "sub.partners-rules": "全部文件夹规则",
    "sub.transfers-targets": "外部服务器",
    "sub.transfers-routes": "收到后自动转发",
    "sub.transfers-pulls": "定时拉取",
    "sub.transfers-jobs": "传输任务记录",
    "sub.security-logs": "操作与传输记录",
    "sub.security-bans": "访问拦截 / IP 封禁",
    "sub.settings-admin": "管理员与免密登录",
    "sub.settings-ports": "网关端口与网络",

    // Primary CTAs per workspace / sub-tab
    "cta.newPartner": "+ 新建合作方",
    "cta.newRule": "+ 添加文件夹规则",
    "cta.newTarget": "+ 新增外部服务器",
    "cta.newRoute": "+ 新增转发规则",
    "cta.newPull": "+ 新增定时拉取",
    "cta.newJob": "+ 手动发送文件",
    "cta.newBan": "+ 手动拦截 IP",
    "cta.addPasskey": "+ 绑定免密设备",

    // Workspace 1: Guide & KPIs
    "guide.toggleLabel": "使用指引",
    "guide.endpointsLabel": "对外连接地址",
    "guide.sftpLabel": "SFTP",
    "guide.ftpLabel": "FTPS / FTP",
    "guide.copyTip": "点击复制地址",
    "guide.copiedEp": "已复制对外连接地址：{value}",
    "guide.isolatedHint": "内部管理后台 · 与外部文件传输入口隔离",
    "guide.step1Title": "1. 接收对方文件",
    "guide.step1Desc": "新建合作方时选「仅接收文件」，对方上传到 /inbox，系统自动归档。",
    "guide.step2Title": "2. 给对方下载文件",
    "guide.step2Desc": "新建合作方时选「仅发送文件」，对方从 /outbox 只读拉取。",
    "guide.step3Title": "3. 主动推送或定时拉取",
    "guide.step3Desc": "前往「自动收发」先添加对方服务器，再配置自动转发或定时拉取。",

    "kpi.partners": "启用合作方",
    "kpi.partnersSub": "点击查看合作方账号",
    "kpi.targets": "外部服务器",
    "kpi.targetsSub": "点击管理外部对接",
    "kpi.jobsFail": "待处理 / 失败任务",
    "kpi.jobsFailSub": "点击排查传输任务",
    "kpi.bans": "当前拦截 IP",
    "kpi.bansSub": "点击查看拦截列表",

    // Workspace 1: Partner Accounts
    "partners.title": "合作方登录账号",
    "partners.searchPh": "搜索合作方名称、账号或文件夹...",
    "partners.searchAria": "搜索合作方账号",
    "partners.chipAll": "全部",
    "partners.chipManual": "自建账号",
    "partners.chipXshipping": "Xshipping 自动同步",
    "partners.colAccount": "合作方 / 账号",
    "partners.colStatus": "状态",
    "partners.colProtocols": "允许方式",
    "partners.colFolders": "授权文件夹",
    "partners.colAuth": "认证与限制",
    "partners.colActions": "操作",
    "partners.xshippingBadge": "Xshipping 同步",
    "partners.xshippingTag": "{username}（Xshipping 自动同步）",
    "partners.authPass": "密码",
    "partners.authKey": "密钥",
    "partners.authBoth": "密码 + 密钥",
    "partners.authNone": "未设凭据",
    "partners.ipAny": "不限 IP",
    "partners.ipCount": "限 {n} 条 IP",
    "partners.ipCountOne": "限 1 条 IP",
    "partners.noFolders": "尚未配置文件夹",
    "partners.moreFolders": "+{n} 个",
    "partners.empty": "还没有任何合作方账号",
    "partners.emptyDesc": "创建一个合作方账号后，系统会生成可直接发给对方的连接信息卡。",
    "partners.emptyFiltered": "没有找到符合筛选条件的合作方账号",

    // Partner Create / Edit Form
    "form.partnerNewTitle": "新建合作方账号",
    "form.partnerEditTitle": "编辑合作方账号：{username}",
    "form.presetLabel": "账号用途（自动配置常用文件夹）",
    "form.presetReceive": "仅接收文件（/inbox）",
    "form.presetSend": "仅发送文件（/outbox）",
    "form.presetBoth": "双向收发（/inbox + /outbox）",
    "form.presetNone": "暂不配置（稍后手动添加）",
    "form.partnerNote": "合作方名称 / 备注",
    "form.partnerNotePh": "例如：顺丰结算、UPS 对账单",
    "form.username": "登录账号",
    "form.usernamePh": "系统自动生成，也可自定义",
    "form.usernameHint": "仅支持字母、数字、点、下划线和短横线。",
    "form.password": "登录密码",
    "form.passwordPh": "输入密码或点击右侧随机生成",
    "form.passwordEditPh": "留空则保持原密码不变",
    "form.storageFolder": "内部存储目录名",
    "form.storageFolderPh": "默认与登录账号同名",
    "form.storageFolderHint": "文件会隔离存放在专属子目录下，避免不同合作方串目录。",
    "form.protocols": "允许连接方式",
    "form.ftpWarn": "提示：普通 FTP 为明文传输，仅在合作方老系统不支持 SFTP / FTPS 时再勾选。",
    "form.allowedIps": "允许登录的 IP 范围（高级）",
    "form.allowedIpsPh": "留空不限制，多个用逗号分隔，如 203.0.113.0/24",
    "form.sshPubKeys": "SSH 公钥（免密登录，每行一把）",
    "form.sshPubKeysPh": "ssh-ed25519 AAAA... partner@company",
    "form.accountEnabled": "启用该合作方账号",
    "form.partialRuleNotice": "账号 {username} 已创建成功，但文件夹规则尚未保存。请修正下方目录后点击重试，系统不会重复建号。",

    // Partner Handoff Delivery Card
    "handoff.title": "合作方接入交付卡",
    "handoff.subtitle": "账号已就绪，请直接复制下方信息发给合作方对接人。",
    "handoff.warn": "安全提醒：密码仅在当前弹窗展示一次，关闭后会自动从页面清除，请先复制保存。",
    "handoff.host": "服务器地址",
    "handoff.protocols": "可用连接方式",
    "handoff.username": "登录账号",
    "handoff.password": "登录密码",
    "handoff.folders": "授权文件夹",
    "handoff.copyZh": "复制中文交付文案",
    "handoff.copyEn": "复制英文交付文案",
    "handoff.closeDone": "我已保存，关闭窗口",
    "handoff.copiedZh": "已复制中文接入说明，可直接发送给合作方",
    "handoff.copiedEn": "已复制英文接入说明，可直接发送给合作方",
    "handoff.copiedConn": "已复制 {username} 的连接信息（不含密码）",
    "handoff.noProtocol": "尚未启用任何连接方式",

    // Partner Detail Drawer
    "drawer.partnerTitle": "合作方账号管理",
    "drawer.xshippingTitle": "由 Xshipping 自动同步（只读）",
    "drawer.xshippingDesc": "该账号的密码、启用状态和文件夹权限由 Xshipping 平台统一维护，如需修改请前往 Xshipping 管理台操作。",
    "drawer.sectionOverview": "基本信息",
    "drawer.sectionFolders": "授权文件夹与权限",
    "drawer.sectionActions": "常用排查与操作",
    "drawer.sectionDanger": "风险操作区",
    "drawer.viewLogs": "查看该账号最近登录与传输记录",
    "drawer.addFolder": "+ 添加文件夹",
    "drawer.editAccount": "编辑账号信息",
    "drawer.deleteAccount": "删除此合作方账号",
    "drawer.jobTitle": "传输任务详情",
    "drawer.logTitle": "操作记录详情",
    "drawer.techDetails": "技术字段（排障参考）",

    // Workspace 1: Folder Rules
    "rules.title": "全部文件夹规则",
    "rules.subHint": "查看或调整合作方看到的文件夹及其读写权限",
    "rules.searchPh": "搜索账号、文件夹路径或存储目录...",
    "rules.searchAria": "搜索文件夹规则",
    "rules.colAccount": "合作方账号",
    "rules.colFolder": "合作方文件夹",
    "rules.colStorage": "内部存储目录",
    "rules.colPerms": "操作权限",
    "rules.colActions": "操作",
    "rules.empty": "还没有配置任何文件夹规则",
    "rules.emptyDesc": "添加规则后，合作方登录后就能看到对应的收发文件夹。",
    "form.ruleNewTitle": "添加文件夹规则",
    "form.ruleEditTitle": "编辑文件夹规则",
    "form.ruleAccount": "所属合作方账号",
    "form.ruleVirtualPath": "合作方看到的文件夹",
    "form.ruleVirtualPathPh": "例如 /inbox 或 /outbox",
    "form.ruleVirtualPathHint": "合作方连接后在客户端里看到的目录路径，以 / 开头。",
    "form.ruleS3Prefix": "对应的内部存储目录",
    "form.ruleS3PrefixPh": "例如 partner_a/inbox/",
    "form.ruleS3PrefixHint": "不能挂载根目录，也不能使用系统保留目录。",
    "form.rulePerms": "允许的操作权限",

    // Workspace 2: Automated Transfers
    "transfers.flow1": "① 添加对方外部服务器",
    "transfers.flow2": "② 设置收到后转发或定时拉取",
    "transfers.flow3": "③ 在任务记录里跟踪送达状态",

    // Targets
    "targets.title": "外部合作方服务器",
    "targets.subHint": "用于我方主动推送文件或定时从对方服务器拉取文件",
    "targets.searchPh": "搜索服务器名称、地址或账号...",
    "targets.searchAria": "搜索外部服务器",
    "targets.colName": "服务器名称",
    "targets.colStatus": "状态",
    "targets.colProto": "协议",
    "targets.colAddr": "地址与端口",
    "targets.colAccount": "账号 / 远端目录",
    "targets.colActions": "操作",
    "targets.empty": "还没有添加外部服务器",
    "targets.emptyDesc": "如需向外部系统自动推送或定时拉取文件，请先添加对方的服务器信息。",
    "form.targetNewTitle": "新增外部服务器",
    "form.targetEditTitle": "编辑外部服务器：{name}",
    "form.targetName": "服务器名称",
    "form.targetNamePh": "例如：海外仓 SFTP、银行对账服务器",
    "form.targetProto": "传输协议",
    "form.targetHost": "服务器主机地址（域名或 IP）",
    "form.targetHostPh": "例如 sftp.partner.com",
    "form.targetPort": "端口号",
    "form.targetPortPh": "留空自动使用默认端口（SFTP 22 / FTP 21）",
    "form.targetUser": "对方登录账号",
    "form.targetUserPh": "对方提供的用户名",
    "form.targetPass": "对方登录密码",
    "form.targetPassPh": "使用密码登录时填写",
    "form.targetPassEditPh": "留空则保持原密码不变",
    "form.targetRemotePath": "默认远端目录",
    "form.targetRemotePathPh": "例如 /upload 或 /",
    "form.targetFingerprint": "对方服务器安全指纹（防冒充校验）",
    "form.targetFingerprintPh": "SHA256:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "form.targetFingerprintHelp": "不知道去哪找？点击查看向合作方 IT 索取方式",
    "form.targetFingerprintGuide": "安全指纹用于确认对方服务器身份、防止连接被冒充。您可以复制下方话术发给合作方技术支持，或让运维执行命令获取：",
    "form.targetCopyAskZh": "复制中文索取话术",
    "form.targetCopyAskEn": "复制英文索取话术",
    "form.targetCopyKeyscan": "复制查询命令",
    "form.targetSshKey": "SSH 私钥（可选，对方要求密钥登录时填写）",
    "form.targetSshKeyPh": "-----BEGIN OPENSSH PRIVATE KEY-----",
    "form.targetSshKeyEditPh": "已加密保存；留空不变，粘贴新私钥可覆盖",
    "form.targetEnabled": "启用该外部服务器",

    // Routes
    "routes.title": "收到文件后自动转发",
    "routes.subHint": "合作方上传文件后，自动转发到指定的外部服务器",
    "routes.searchPh": "搜索规则名称、来源账号或文件名...",
    "routes.searchAria": "搜索自动转发规则",
    "routes.colName": "规则名称",
    "routes.colStatus": "状态",
    "routes.colSource": "来源账号",
    "routes.colMatch": "监听目录 / 文件名",
    "routes.colTarget": "转发目标",
    "routes.colActions": "操作",
    "routes.anyAccount": "任意合作方账号",
    "routes.allFiles": "全部文件",
    "routes.empty": "还没有配置自动转发规则",
    "routes.emptyDesc": "当合作方把文件传到您的网关后，可在这里配置自动转发给下游系统。",
    "form.routeNewTitle": "新增自动转发规则",
    "form.routeEditTitle": "编辑自动转发规则：{name}",
    "form.routeName": "规则名称",
    "form.routeNamePh": "例如：收到订单后自动推送给仓库",
    "form.routeSource": "来源合作方账号",
    "form.routeOrphan": "原账号已删除（请重新选择）",
    "form.routeOrphanErr": "原来源合作方账号已被删除，请先重新选择一个有效账号或「任意合作方账号」后再保存。",
    "form.routePathPrefix": "监听的合作方文件夹",
    "form.routePathPrefixPh": "例如 /inbox（留空或填 / 监听全部目录）",
    "form.routeGlob": "只处理匹配的文件名",
    "form.routeGlobPh": "例如 *.csv 或 order_*.xml（留空处理全部）",
    "form.routeTarget": "转发到哪台外部服务器",
    "form.routeSubpath": "投递到对方子目录（可选）",
    "form.routeSubpathPh": "例如 orders/daily",
    "form.routeEnabled": "启用该转发规则",

    // Pulls
    "pulls.title": "定时自动拉取",
    "pulls.subHint": "按固定周期从外部服务器拉取新文件并归档到内部存储",
    "pulls.searchPh": "搜索任务名称、服务器或目录...",
    "pulls.searchAria": "搜索定时拉取任务",
    "pulls.colName": "任务名称",
    "pulls.colStatus": "状态",
    "pulls.colTarget": "来源服务器",
    "pulls.colPaths": "远端目录 → 内部目录",
    "pulls.colSchedule": "拉取频率 / 最近执行",
    "pulls.colActions": "操作",
    "pulls.runNow": "立即拉取",
    "pulls.runQueued": "已触发立即拉取，请稍后刷新查看结果",
    "pulls.neverRun": "尚未执行",
    "pulls.deleteTag": "拉后删源文件",
    "pulls.empty": "还没有定时拉取任务",
    "pulls.emptyDesc": "如果合作方把文件放在他们的服务器上，可以在这里设置定时自动取回。",
    "form.pullNewTitle": "新增定时拉取任务",
    "form.pullEditTitle": "编辑定时拉取任务：{name}",
    "form.pullName": "任务名称",
    "form.pullNamePh": "例如：定时拉取银行对账单",
    "form.pullTarget": "来源外部服务器",
    "form.pullInterval": "拉取间隔（秒，最少 30 秒）",
    "form.pullIntervalPreview": "当前频率：{human}",
    "form.pullRemotePath": "对方服务器目录",
    "form.pullRemotePathPh": "例如 /outbox 或 /statements",
    "form.pullGlob": "只拉取匹配的文件名",
    "form.pullGlobPh": "例如 *.csv（留空拉取全部）",
    "form.pullS3Prefix": "保存到内部存储目录",
    "form.pullS3PrefixPh": "例如 bank/statements/",
    "form.pullDeleteAfter": "拉取成功后删除对方服务器原文件",
    "form.pullDeleteWarn": "数据风险提醒：开启后，文件一旦拉取成功就会从对方服务器永久删除且无法恢复，请务必先与合作方确认后再勾选！",
    "form.pullEnabled": "启用该定时拉取任务",

    // Jobs
    "jobs.title": "传输任务记录",
    "jobs.subHint": "展示最近 100 条主动发送 / 自动转发任务的送达结果",
    "jobs.searchPh": "搜索文件名、服务器或错误信息...",
    "jobs.searchAria": "搜索传输任务",
    "jobs.chipAll": "全部",
    "jobs.chipFailed": "发送失败",
    "jobs.chipPending": "排队 / 发送中",
    "jobs.chipSuccess": "已送达",
    "jobs.colStatus": "状态",
    "jobs.colFile": "文件信息",
    "jobs.colTarget": "目标服务器",
    "jobs.colRetry": "重试 / 说明",
    "jobs.colTime": "创建时间",
    "jobs.colActions": "操作",
    "jobs.retryCount": "已重试 {n} 次",
    "jobs.retrySuccess": "已重新加入发送队列",
    "jobs.empty": "暂无传输任务记录",
    "jobs.emptyDesc": "当自动转发触发或您手动发送文件时，任务进度会显示在这里。",
    "form.jobNewTitle": "手动发送单个文件",
    "form.jobTarget": "目标外部服务器",
    "form.jobSourceKey": "内部存储文件路径",
    "form.jobSourceKeyPh": "例如 partner_a/outbox/report.csv",
    "form.jobRemoteName": "对方保存的文件名（可选）",
    "form.jobRemoteNamePh": "留空则保持原文件名",
    "form.jobRemoteSubpath": "投递到对方子目录（可选）",
    "form.jobRemoteSubpathPh": "例如 incoming/2026",

    // Workspace 3: Security & Logs
    "logs.title": "操作与传输记录",
    "logs.totalHint": "共 {total} 条记录",
    "logs.searchPh": "搜索账号、来源 IP、路径或关键词...",
    "logs.searchAria": "搜索操作与传输记录",
    "logs.chipAll": "全部记录",
    "logs.chipFail": "仅看失败",
    "logs.chipPartner": "合作方传输",
    "logs.chipAdmin": "后台管理",
    "logs.colTime": "时间",
    "logs.colActor": "账号 / 方式",
    "logs.colAction": "操作",
    "logs.colPath": "路径 / 摘要",
    "logs.colResult": "结果",
    "logs.colActions": "详情",
    "logs.empty": "没有匹配的操作或传输记录",
    "logs.emptyDesc": "可以尝试清空搜索词或切换上方筛选标签。",
    "logs.detailIp": "来源 IP",
    "logs.detailSize": "文件大小",
    "logs.detailProtocol": "接入方式",
    "logs.detailMsg": "详细说明",
    "logs.jumpBanIp": "查看拦截列表",

    // IP Bans
    "bans.title": "访问拦截 / IP 封禁",
    "bans.subHint": "连续 5 次密码错误自动临时拦截，手动拦截或解封会立即生效",
    "bans.searchPh": "搜索被拦截的 IP 或原因...",
    "bans.searchAria": "搜索拦截 IP",
    "bans.viewerIpBanner": "您当前的访问 IP 为 {ip}。系统已开启防自锁保护，禁止封禁当前 IP。",
    "bans.selfBanError": "不能拦截您当前正在使用的 IP（{ip}），否则会立刻把自己锁在后台外面。",
    "bans.truncated": "当前共有 {total} 条拦截记录，界面仅展示最近 {shown} 条，请使用上方搜索框定位。",
    "bans.colIp": "IP 地址",
    "bans.colType": "拦截类型 / 失败次数",
    "bans.colExpire": "解封时间",
    "bans.colReason": "拦截原因",
    "bans.colActions": "操作",
    "bans.autoLevel": "自动防护（第 {level} 级）",
    "bans.manualType": "手动拦截",
    "bans.failCount": "失败 {n} 次",
    "bans.unban": "解除拦截",
    "bans.unbanned": "已解除对 {ip} 的拦截",
    "bans.empty": "当前没有被拦截的 IP",
    "bans.emptyDesc": "所有合法访问均正常放行；如发现异常扫描，可点击右上角手动拦截。",
    "form.banNewTitle": "手动拦截异常 IP",
    "form.banSelfWarn": "注意：拦截 IP 会同时阻断该 IP 访问文件网关与管理后台。您的当前 IP 为 {ip}，请勿填写公司出口或本人 IP。",
    "form.banIp": "需要拦截的 IP 地址",
    "form.banIpPh": "例如 203.0.113.10 或 2001:db8::1",
    "form.banDuration": "拦截时长",
    "form.banReason": "拦截原因",
    "form.banReasonPh": "例如：异常暴力破解、未知扫描",
    "form.banDefaultReason": "手动拦截异常访问",
    "dur.10m": "10 分钟",
    "dur.1h": "1 小时（推荐默认）",
    "dur.24h": "24 小时",
    "dur.7d": "7 天",
    "dur.30d": "30 天",
    "dur.perm": "永久拦截",

    // Workspace 4: Settings - Admin & Passkeys
    "admin.title": "管理员登录凭据",
    "admin.badgeDefault": "使用默认口令",
    "admin.badgeCustom": "自定义凭据已生效",
    "admin.badgeChecking": "检测中",
    "admin.updatedAt": "上次更新：{time}",
    "admin.userLabel": "当前管理员账号",
    "admin.passLabel": "设置新登录密码（至少 10 位，留空保持不变）",
    "admin.passPh": "留空则不修改当前密码",
    "admin.saveBtn": "保存管理员凭据",
    "admin.saved": "管理员凭据已保存，下次登录请使用新账号密码",
    "admin.userCopied": "已复制管理员账号",
    "admin.userRegenOk": "已生成新的安全管理员账号，点击「保存管理员凭据」后生效",
    "admin.securitySummary": "安全原理说明（可选查看）",
    "admin.securityDetail": "管理员账号带有防撞库校验位，登录密码在服务端经加盐哈希与加密保存，退出或切换页面时浏览器会主动清除输入缓存。",

    "passkey.title": "免密生物识别设备（指纹 / 面容）",
    "passkey.subHint": "绑定本机 Touch ID、Face ID、Windows Hello 或安全密钥，免输密码快速登录",
    "passkey.colName": "设备名称",
    "passkey.colCreated": "绑定时间",
    "passkey.colLastUsed": "最近登录",
    "passkey.colTech": "设备标识",
    "passkey.colActions": "操作",
    "passkey.neverUsed": "尚未登录",
    "passkey.empty": "尚未绑定任何免密设备",
    "passkey.emptyDesc": "点击「+ 绑定免密设备」，下次即可用指纹或面容一键进入控制台。",
    "form.passkeyNewTitle": "绑定本机免密设备",
    "form.passkeyName": "给这台设备起个名字",
    "form.passkeyNamePh": "例如：办公 MacBook、个人手机、YubiKey",
    "form.passkeyDefaultName": "我的免密设备",
    "passkey.registerOk": "免密设备绑定成功",
    "passkey.deleteOk": "已解绑该免密设备",

    // Workspace 4: Settings - Ports & Network
    "ports.title": "网关端口与网络配置",
    "ports.opsBadge": "运维高级",
    "ports.summaryDesc": "当前端口处于只读保护状态，防止误操作中断生产传输。仅在确认无大文件传输时点击右侧「修改端口」。",
    "ports.unlockBtn": "修改端口",
    "ports.cancelEditBtn": "退出修改",
    "ports.refreshFwBtn": "核验防火墙",
    "ports.saveBtn": "保存并生效",
    "ports.sftpService": "SFTP 加密服务",
    "ports.ftpService": "FTP / FTPS 服务",
    "ports.pasvRange": "FTP 被动数据端口段",
    "ports.reloadPort": "内部同步端口（已锁定）",
    "ports.serviceOn": "已开启 · 端口 {port}",
    "ports.serviceOff": "已关闭",
    "ports.fwStatus": "云防火墙联动",
    "ports.fwLinked": "已自动联动",
    "ports.fwUnlinked": "未配置联动",
    "ports.fwChecking": "检测中",
    "ports.fwRefreshed": "已核验最新防火墙规则",
    "ports.enableSftp": "启用 SFTP 加密服务",
    "ports.enableFtp": "启用 FTP / FTPS 服务",
    "ports.sftpPortLabel": "SFTP 端口",
    "ports.ftpPortLabel": "FTP / FTPS 端口",
    "ports.reloadLockedLabel": "内部管理与同步端口（已锁定 8443）",
    "ports.pasvStart": "被动数据起始端口",
    "ports.pasvEnd": "被动数据结束端口",
    "ports.pasvCount": "共 {n} 个端口（上限 10 个）",
    "ports.pasvInvalid": "端口范围无效或超出 10 个上限",
    "ports.confirmTitle": "确认修改生产网关端口？",
    "ports.confirmDesc": "此操作会更新云防火墙规则并平滑重启生产网关，当前正在进行的文件传输可能会被中断。请仔细核对变更前后对比：",
    "ports.confirmBtn": "确认修改并重启网关",
    "ports.confirmNoChange": "端口配置未发生变化，无需重启网关。",
    "ports.drainTitle": "正在平滑切换端口并排空旧连接...",
    "ports.drainDesc": "旧连接最长等待排空 {total} 秒（预计剩余 {remain} 秒）。系统每 5 秒自动核验新端口是否生效，请勿重复提交。",
    "ports.drainVerifyNow": "立即核验状态",
    "ports.drainReady": "新端口已核验生效，旧防火墙规则已同步清理。",
    "ports.drainPrunedNoTitle": "新端口已生效，但旧云防火墙规则未能自动清理",
    "ports.drainPrunedNo": "新端口已生效，但旧云防火墙规则未能自动清理，请点击「立即核验状态」重试或核查 UpCloud 防火墙。",
    "ports.drainTimeout": "等待核验超时，请点击「立即核验状态」确认当前生效端口。",
    "ports.verifyNotReady": "网关仍在启动或端口尚未切换生效（状态：{status}），请稍后再核验。",
    "ports.fwErrBadge": "防火墙异常",
    "ports.errNoneEnabled": "SFTP 和 FTP/FTPS 至少需要启用一项。",
    "ports.errPortConflict": "SFTP、FTP 控制端口与 8443 内部端口不能互相冲突。",
    "ports.errReservedPort": "不能使用系统保留端口（22、25、53、80、443、26379）。",
    "ports.errPasvRange": "被动数据端口需在 1024–65535 之间，起始不能大于结束，且最多 10 个连续端口。",
    "ports.rollbackTitle": "端口切换未完成，请核查以下状态",
    "login.errMissing": "请填写管理员账号和密码后再登录。",
    "login.errMissingPass": "请填写管理员密码后再登录。",
    "admin.userUnconfiguredPh": "尚未生成，请先点击右侧「重新生成」",
    "common.partialLoadWarn": "部分数据加载失败，已展示可用内容，可稍后点「刷新」重试。",
    "ports.fwRulesSummary": "查看云防火墙受管放行规则（运维参考）",
    "ports.fwColPos": "序号",
    "ports.fwColProto": "协议",
    "ports.fwColPort": "放行端口",
    "ports.fwColComment": "规则标记",
    "ports.fwEmpty": "暂未查询到受管防火墙规则，可点击「核验防火墙」加载。",

    // Confirmation Dialogs
    "confirm.disableTitle": "确认停用该生产配置？",
    "confirm.disableDesc": "停用「{name}」后会立即生效，相关合作方或自动任务将停止传输，您可以随时重新启用。",
    "confirm.disableBtn": "确认停用",
    "confirm.deleteTitle": "确认永久删除？",
    "confirm.deleteDesc": "删除「{name}」后无法撤销，请确认当前业务不再依赖此配置。",
    "confirm.deleteBtn": "确认删除",
    "confirm.unbanTitle": "确认解除 IP 拦截？",
    "confirm.unbanDesc": "解除后，{ip} 将立即恢复访问文件网关与后台的权限。",
    "confirm.unbanBtn": "确认解除",
    "confirm.passkeyDeleteDesc": "解绑「{name}」后，该设备将无法继续使用指纹或面容快捷登录。",

    // Humanizer labels (permissions, statuses, actions)
    "perm.list": "查看列表",
    "perm.read": "下载",
    "perm.write": "上传",
    "perm.mkdir": "新建文件夹",
    "perm.rename": "重命名",
    "perm.delete": "删除",

    "status.pending": "等待发送",
    "status.running": "发送中",
    "status.success": "已送达",
    "status.failed": "发送失败",
    "status.ok": "成功",
    "status.denied": "已拒绝",
    "status.error": "失败",
    "status.enabled": "已启用",
    "status.disabled": "已停用",
    "status.active": "生效中",
    "status.expired": "已到期",

    "action.login": "登录",
    "action.logout": "退出登录",
    "action.cookie_auth": "会话校验",
    "action.bearer_auth": "令牌校验",
    "action.upload": "上传文件",
    "action.download": "下载文件",
    "action.delete": "删除文件",
    "action.rmdir": "删除文件夹",
    "action.mkdir": "新建文件夹",
    "action.rename": "重命名",
    "action.list": "查看目录",
    "action.deliver": "转发文件",
    "action.pull": "定时拉取",
    "action.inbound_quarantine": "异常文件隔离",
    "action.ip_ban": "拦截 IP",
    "action.ip_unban": "解除 IP 拦截",
    "action.ports_update": "修改网关端口",
    "action.admin_auth_update": "更新管理员凭据",
    "action.passkey_register": "绑定免密设备",
    "action.passkey_delete": "解绑免密设备",
    "action.user_create": "新建合作方",
    "action.user_update": "更新合作方",
    "action.user_delete": "删除合作方",
    "action.rule_create": "新增文件夹规则",
    "action.rule_update": "更新文件夹规则",
    "action.rule_delete": "删除文件夹规则",
    "action.target_create": "新增外部服务器",
    "action.target_update": "更新外部服务器",
    "action.target_delete": "删除外部服务器",
    "action.route_create": "新增转发规则",
    "action.route_update": "更新转发规则",
    "action.route_delete": "删除转发规则",
    "action.pull_create": "新增拉取任务",
    "action.pull_update": "更新拉取任务",
    "action.pull_delete": "删除拉取任务",
    "action.pull_run": "立即拉取",
    "action.job_create": "手动发送文件",
    "action.job_retry": "重试传输任务",

    // Templates: SFTP Fingerprint IT Request & Partner Handoff
    "tpl.fingerprintAsk": "您好，为了安全对接贵司 SFTP 服务器（{host}:{port}），防止连接被冒充，麻烦请技术同事提供该服务器的 SSH Host Key 指纹（SHA256 格式，例如 SHA256:xxxx）。可在服务器上或命令行运行 `ssh-keyscan -p {port} {host} | ssh-keygen -lf -` 获取，感谢支持！",
    "tpl.handoffHeader": "【文件传输接入信息】",
    "tpl.handoffPartner": "合作方：{note}",
    "tpl.handoffHost": "服务器地址：{host}",
    "tpl.handoffProtocols": "可用连接方式：",
    "tpl.handoffUser": "登录账号：{username}",
    "tpl.handoffPass": "登录密码：{password}",
    "tpl.handoffPassOmitted": "（为保障安全未附密码，请使用建号时提供的密码）",
    "tpl.handoffFolders": "授权目录与权限：",
    "tpl.handoffNoFolder": "  - 暂未分配目录，请联系运营人员配置",
    "tpl.handoffFooter": "如有连接问题，请将报错截图与您的出口 IP 发给我们排查。",

    // Interval units
    "interval.sec": "每 {n} 秒",
    "interval.min": "每 {n} 分钟",
    "interval.minSec": "每 {m} 分 {s} 秒",
    "interval.hour": "每 {n} 小时",
    "interval.hourMin": "每 {h} 小时 {m} 分",
    "interval.day": "每 {n} 天",
    "interval.dayExact": "每天一次",

    // Balanced Ops View & Diagnostic Details Mode
    "diag.toggleLabel": "排障详情",
    "diag.toggleTip": "开启后显示短 ID、原始技术码、Xshipping 元信息，并默认展开抽屉技术详情与原始 JSON",
    "diag.enabledToast": "已开启排障详情模式",
    "diag.disabledToast": "已切回默认平衡视图",
    "diag.copiedId": "已复制完整 ID：{id}",
    "diag.copiedIp": "已复制 IP：{ip}",
    "diag.copiedFp": "已复制 SSH 指纹",
    "diag.copiedJson": "已复制脱敏 JSON",
    "diag.moreIps": "+{n} 条",
    "diag.expandText": "展开全文",
    "diag.collapseText": "收起",
    "diag.techSectionSummary": "技术详情与原始 JSON（排障）",
    "diag.jsonTitle": "脱敏结构化数据（JSON）",
    "diag.copyJson": "复制 JSON",
    "diag.jsonSafeHint": "仅包含排障白名单字段（已折叠公钥注释）；外发前仍请确认脱敏。",
    "diag.fieldId": "记录 ID (UUID)",
    "diag.fieldCreatedIso": "创建时间 (ISO / ms)",
    "diag.fieldUpdatedIso": "更新时间 (ISO / ms)",
    "diag.fieldBindingId": "外部绑定 ID",
    "diag.fieldFencingRev": "同步代际 (fencing)",
    "diag.fieldManagedEnv": "托管环境",
    "diag.fieldStoragePrefix": "原始存储前缀",
    "targets.authPass": "密码认证",
    "targets.authKey": "SSH 密钥",
    "targets.authBoth": "密码 + 密钥",
    "targets.authNone": "未设凭据",
    "targets.tempRename": ".part 原子写入",
    "targets.fpMissing": "未设 SSH 指纹",
    "targets.fpCopyTip": "点击复制完整 SSH 指纹",
    "pulls.nextPaused": "已暂停调度",
    "pulls.nextDue": "即将执行",
    "pulls.nextOverdue": "待调度（已逾期）",
    "pulls.nextAt": "下次：{time}",
    "jobs.nextRetryDue": "即将重试",
    "jobs.nextRetryAt": "下次重试：{time}",
    "jobs.subpathLabel": "子目录：{subpath}",
    "logs.exactFilterAria": "当前精确筛选条件",
    "logs.exactFilterPrefix": "精确筛选：",
    "logs.exactUserTag": "账号 = {val}",
    "logs.exactIpTag": "来源 IP = {val}",
    "logs.clearExact": "清除",
    "logs.filterByUserTip": "点击精确筛选该账号的日志",
    "logs.filterByIpTip": "点击精确筛选该来源 IP 的日志",
    "logs.banThisIp": "拦截该 IP",
    "logs.selfIpDisabled": "当前本机 IP（不可拦截）",
    "logs.alreadyBanned": "已在拦截列表（查看）",
    "logs.banFromLogReason": "来自日志排查（{action} / {user}）",
    "form.banPrivateWarn": "高危提醒：{ip} 属于回环或内网/局域网地址（或共享出口），拦截后可能影响同网络管理员与合作方接入，请务必二次确认。",
    "ports.reloadBtn": "探活并重载网关",
    "ports.reloading": "探活重载中...",
    "ports.reloadOk": "网关重载成功：内存已加载 {users} 个账号（含停用）、{bans} 条拦截规则",
    "ports.reloadMismatch": "网关已响应重载，但监听端口与数据库配置不一致（{status}）",
    "ports.reloadUnreachable": "无法连接网关内部重载端口（{status}）",
    "ports.liveStatusLabel": "网关实时态",
    "ports.liveUnchecked": "尚未探测",
    "ports.liveReady": "监听一致 · 运行正常",
    "ports.liveMismatch": "端口不一致",
    "ports.liveUnreachable": "暂不可达",
    "ports.liveUsersLabel": "内存已加载账号（含停用）",
    "ports.liveBansLabel": "内存拦截 IP",
    "ports.liveCheckedAt": "探测时间",
    "ops.cockpitAria": "网关实时运行与队列状态",
    "ops.gwCardTitle": "网关运行态",
    "ops.gwOnline": "在线就绪",
    "ops.gwDraining": "优雅排空中",
    "ops.gwNotReady": "启动加载中",
    "ops.gwUnreachable": "后端网关不可达",
    "ops.gwUptime": "已运行 {time}",
    "ops.gwConns": "活跃连接：协议 {proto} · 管理 {https}",
    "ops.gwPassive": "被动 IP：{host}",
    "ops.secCardTitle": "SSH 指纹与 TLS 证书",
    "ops.sshFpCopyTip": "点击复制本网关 SSH Host Key SHA-256 指纹给合作方校验",
    "ops.sshFpMissing": "未上报 SSH 指纹",
    "ops.sshFpCopied": "已复制网关 SSH 主机指纹",
    "ops.certDays": "证书剩 {days} 天（{cn}）",
    "ops.certExpired": "证书已过期（{cn}）",
    "ops.certUnknown": "待获取证书信息",
    "ops.selfGuard": "防自环：{ips} IP{tls}",
    "ops.selfGuardTls": " + TLS 校验",
    "ops.xqCardTitle": "xqueued 入站通知队列",
    "ops.xqQueueName": "队列名：{name}",
    "ops.xqEnabled": "已启用",
    "ops.xqDisabled": "已禁用（{reason}）",
    "ops.xqUnconfigured": "未配置",
    "ops.xqUnprobed": "等待探测",
    "ops.xqCounts": "成功 {ok} · 失败 {fail} · 丢弃 {drop} · 在途 {inflight}",
    "ops.xqLastOk": "最近成功：{time}",
    "ops.xqLastErr": "最近错误：{status} {code} {reason}",
    "ops.capCardTitle": "Xshipping 内存与并发池",
    "ops.memUsage": "内存预算：{used} / {limit}",
    "ops.poolProd": "Prod 数据池",
    "ops.poolStg": "Staging 数据池",
    "ops.poolCtrl": "控制面池",
    "ops.poolCpu": "CPU 阻塞池",
    "ops.pulse24h": "近 24h：真实传输 {ok} 成功 / {fail} 失败 · 拦截扫库 {scan}",
    "ops.probeNow": "刷新实况",
    "partners.colLastActive": "最近活跃",
    "partners.neverActive": "暂无记录",
    "partners.credWarnBadge": "⚠ 无认证凭据",
    "partners.credWarnTip": "该账号已启用但既未设置密码也未绑定 SSH 公钥，外部合作方当前无法登录",
    "sub.transfers-mft": "Xshipping 通道流水",
    "mft.title": "Xshipping 托管通道流水",
    "mft.subHint": "实时追踪 Xshipping 物流商外发预报、主动拉回执、远端确认、入站归档与防自环拦截",
    "mft.searchPh": "搜索承运商主机、文件名、绑定 ID 或错误码...",
    "mft.searchAria": "搜索 Xshipping 通道流水",
    "mft.viewAllLogs": "在完整日志中筛选",
    "mft.colActor": "环境 / 绑定",
    "mft.colTarget": "目标 / 文件路径",
    "mft.empty": "暂无 Xshipping 通道审计记录",
    "mft.emptyDesc": "当 Xshipping 通过网关执行外发预报、拉回执或入站归档时，流水会自动汇总展示在这里。",
    "pulls.historyBtn": "拉取历史",
    "pulls.historyTitle": "定时拉取历史：{name}",
    "pulls.historyEmpty": "该计划尚未拉取过文件",
    "pulls.historyTotal": "共记录 {total} 份已拉取文件（展示最近 {shown} 条）",
    "logs.chipClean": "全部（已去扫库噪音）",
    "logs.chipTransfers": "仅文件传输",
    "logs.chipXshipping": "Xshipping MFT",
    "logs.chipAuth": "登录与扫库",
    "logs.chipAllRaw": "全部原始",
    "logs.protoAll": "全部协议",
    "logs.protoAria": "按协议筛选",
    "logs.rangeAll": "全部时间",
    "logs.range1h": "近 1 小时",
    "logs.range24h": "近 24 小时",
    "logs.range7d": "近 7 天",
    "logs.range30d": "近 30 天",
    "logs.rangeAria": "按时间范围筛选",
    "logs.colSize": "大小",
    "logs.exportBtn": "导出 CSV",
    "logs.exportScoped": "导出当前筛选（{n} 条）",
    "logs.exportStarted": "已开始导出当前筛选结果（最多 1000 条 CSV）",
    "logs.loading": "正在加载日志记录...",
    "logs.filteredHint": "当前筛选 {shown} 条 · 全库共 {grand} 条",
    "logs.clearAllFilters": "清空全部筛选",
    "logs.sumTransfers24h": "近 24h 文件传输：{ok} 成功 / {fail} 失败",
    "logs.sumXshipping24h": "Xshipping MFT：{ok} 成功 / {fail} 失败",
    "logs.sumScanner24h": "已识别扫库拒登：{n} 次",
    "action.outbound_push": "Xshipping 外发推送",
    "action.outbound_pull_ack": "Xshipping 拉取回执",
    "action.outbound_ack_remote": "Xshipping 远端确认",
    "action.inbound_download": "Xshipping 入站下载",
    "action.inbound_ack": "Xshipping 入站归档",
    "action.inbound_account_sync": "Xshipping 账号同步",
    "action.policy_block": "安全策略拦截",
    "action.ports_verify": "端口与防火墙核验",
  },

  en: {
    // Brand & Global Chrome
    "app.title": "SFTP / FTP Gateway Console",
    "app.loginTitle": "Sign In · SFTP / FTP Gateway Console",
    "brand.title": "File Gateway",
    "brand.sub": "Partner File Transfer Console",
    "lang.switchLabel": "中文",
    "lang.switchAria": "Switch interface to Chinese",
    "nav.menuOpen": "Open navigation menu",
    "nav.menuClose": "Close navigation menu",
    "nav.aria": "Primary workspace navigation",
    "nav.groupBusiness": "Operations",
    "nav.groupSystem": "Security & System",
    "nav.systemControls": "System controls",

    // Connection Status
    "conn.connecting": "Connecting...",
    "conn.ok": "Service Healthy",
    "conn.error": "Connection Issue",
    "conn.retrying": "Reconnecting...",
    "conn.storagePrefix": "Storage Root",

    // Topbar & Common Actions
    "btn.refresh": "Refresh",
    "btn.refreshing": "Refreshing...",
    "btn.logout": "Sign Out",
    "btn.loggingOut": "Signing out...",
    "btn.save": "Save",
    "btn.saving": "Saving...",
    "btn.cancel": "Cancel",
    "btn.close": "Close",
    "btn.confirm": "Confirm",
    "btn.edit": "Edit",
    "btn.delete": "Delete",
    "btn.manage": "Manage",
    "btn.view": "View",
    "btn.copy": "Copy",
    "btn.copyConn": "Copy Info",
    "btn.retry": "Retry",
    "btn.enable": "Enable",
    "btn.disable": "Disable",
    "btn.show": "Show",
    "btn.hide": "Hide",
    "btn.generate": "Regenerate",
    "btn.genPass": "Generate Strong",
    "btn.done": "Done",
    "btn.reset": "Clear Filters",
    "btn.dismiss": "Dismiss notification",

    // Common States & Labels
    "common.enabled": "Active",
    "common.disabled": "Disabled",
    "common.active": "Active",
    "common.expired": "Expired",
    "common.all": "All",
    "common.none": "None",
    "common.unknown": "Unknown",
    "common.optional": "Optional",
    "common.required": "Required",
    "common.loading": "Loading...",
    "common.advanced": "Advanced Settings (Optional)",
    "common.copied": "Copied to clipboard",
    "common.copyFailed": "Copy failed. Please select and copy manually.",
    "common.dataRefreshed": "Data refreshed",
    "common.saved": "Saved successfully",
    "common.deleted": "Deleted",
    "common.updated": "Updated",
    "common.sessionExpired": "Your session expired. Returning to sign-in...",
    "common.logoutFailed": "Sign-out did not complete. Please retry so your session is closed: {reason}",
    "common.loadFailed": "Failed to load data: {reason}",
    "common.actionFailed": "Action failed: {reason}",

    // Pagination
    "pager.perPage": "Rows",
    "pager.items": "{n} rows",
    "pager.info": "Page {page} of {totalPages} · {total} total",
    "pager.first": "First",
    "pager.prev": "Previous",
    "pager.next": "Next",
    "pager.last": "Last",

    // Login Page
    "login.heading": "File Transfer Gateway",
    "login.subPasskey": "Sign in quickly with your device passkey / biometrics, or use your admin credentials.",
    "login.subPassword": "Sign in with your admin username and password. You can add biometric passkeys later in Settings.",
    "login.passkeyBtn": "Sign in with Passkey / Biometrics",
    "login.passkeyWaiting": "Waiting for device verification...",
    "login.passkeyUnsupported": "This browser does not support passkeys. Please sign in with your password.",
    "login.passkeyNoCred": "No passkey credential was returned. Please retry or use your password.",
    "login.passkeyFailed": "Passkey sign-in failed: {reason}",
    "login.orDivider": "or sign in with credentials",
    "login.userLabel": "Admin Username",
    "login.userPh": "Enter your admin username",
    "login.passLabel": "Admin Password",
    "login.passPh": "Enter your admin password",
    "login.submitBtn": "Sign In",
    "login.submitting": "Signing in...",
    "login.failed": "Sign-in failed: {reason}",
    "login.securitySummary": "Security details",
    "login.securityDetail": "Sessions are protected with strict same-origin cookies. Repeated failed attempts trigger temporary automatic IP protection.",

    // 4 Workspaces & Sub-tabs
    "ws.partners": "Partner Access",
    "ws.transfers": "Auto Transfers",
    "ws.security": "Security & Logs",
    "ws.settings": "System Settings",

    "sub.partners-accounts": "Partner Accounts",
    "sub.partners-rules": "All Folder Rules",
    "sub.transfers-targets": "External Servers",
    "sub.transfers-routes": "Auto-Forward",
    "sub.transfers-pulls": "Scheduled Pulls",
    "sub.transfers-jobs": "Transfer Jobs",
    "sub.security-logs": "Activity & Transfers",
    "sub.security-bans": "Blocked IPs",
    "sub.settings-admin": "Admin & Passkeys",
    "sub.settings-ports": "Ports & Network",

    // Primary CTAs
    "cta.newPartner": "+ New Partner",
    "cta.newRule": "+ Add Folder Rule",
    "cta.newTarget": "+ Add External Server",
    "cta.newRoute": "+ Add Auto-Forward",
    "cta.newPull": "+ Add Scheduled Pull",
    "cta.newJob": "+ Send File Now",
    "cta.newBan": "+ Block IP",
    "cta.addPasskey": "+ Add Passkey Device",

    // Workspace 1: Guide & KPIs
    "guide.toggleLabel": "Quick Guide",
    "guide.endpointsLabel": "Transfer endpoints",
    "guide.sftpLabel": "SFTP",
    "guide.ftpLabel": "FTPS / FTP",
    "guide.copyTip": "Click to copy endpoint",
    "guide.copiedEp": "Copied endpoint: {value}",
    "guide.isolatedHint": "Internal console · Isolated from external transfer ports",
    "guide.step1Title": "1. Receive files",
    "guide.step1Desc": "Create a Receive-Only partner account. Partners upload to /inbox and files archive automatically.",
    "guide.step2Title": "2. Share files for download",
    "guide.step2Desc": "Create a Send-Only partner account. Partners download read-only files from /outbox.",
    "guide.step3Title": "3. Auto-forward or scheduled pull",
    "guide.step3Desc": "Open Automated Transfers to register a partner server, then configure forwarding or pulls.",

    "kpi.partners": "Active Partners",
    "kpi.partnersSub": "View partner accounts",
    "kpi.targets": "External Servers",
    "kpi.targetsSub": "Manage outbound targets",
    "kpi.jobsFail": "Queued / Failed Jobs",
    "kpi.jobsFailSub": "Inspect transfer jobs",
    "kpi.bans": "Blocked IPs",
    "kpi.bansSub": "Review blocked traffic",

    // Workspace 1: Partner Accounts
    "partners.title": "Partner Accounts",
    "partners.searchPh": "Search partner name, username, or folder...",
    "partners.searchAria": "Search partner accounts",
    "partners.chipAll": "All",
    "partners.chipManual": "Manual",
    "partners.chipXshipping": "Xshipping Synced",
    "partners.colAccount": "Partner / Account",
    "partners.colStatus": "Status",
    "partners.colProtocols": "Protocols",
    "partners.colFolders": "Granted Folders",
    "partners.colAuth": "Auth & Access",
    "partners.colActions": "Actions",
    "partners.xshippingBadge": "Xshipping Synced",
    "partners.xshippingTag": "{username} (Xshipping Synced)",
    "partners.authPass": "Password",
    "partners.authKey": "SSH Key",
    "partners.authBoth": "Password + Key",
    "partners.authNone": "No Credentials",
    "partners.ipAny": "Any IP",
    "partners.ipCount": "{n} IP rules",
    "partners.ipCountOne": "1 IP rule",
    "partners.noFolders": "No folders assigned",
    "partners.moreFolders": "+{n} more",
    "partners.empty": "No partner accounts yet",
    "partners.emptyDesc": "Create a partner account to generate a ready-to-share handoff card with login details.",
    "partners.emptyFiltered": "No partner accounts match your current filter",

    // Partner Create / Edit Form
    "form.partnerNewTitle": "New Partner Account",
    "form.partnerEditTitle": "Edit Partner Account: {username}",
    "form.presetLabel": "Account Purpose (Auto-creates folders)",
    "form.presetReceive": "Receive Only (/inbox)",
    "form.presetSend": "Send Only (/outbox)",
    "form.presetBoth": "Two-Way (/inbox + /outbox)",
    "form.presetNone": "Configure folders later",
    "form.partnerNote": "Partner Name / Note",
    "form.partnerNotePh": "e.g. DHL Billing, Warehouse EDI",
    "form.username": "Username",
    "form.usernamePh": "Auto-generated or custom",
    "form.usernameHint": "Letters, numbers, dots, underscores, and hyphens only.",
    "form.password": "Password",
    "form.passwordPh": "Enter password or click Generate Strong",
    "form.passwordEditPh": "Leave blank to keep existing password",
    "form.storageFolder": "Storage Folder Name",
    "form.storageFolderPh": "Defaults to the username",
    "form.storageFolderHint": "Isolates this partner's files inside its own storage directory.",
    "form.protocols": "Allowed Protocols",
    "form.ftpWarn": "Note: Plain FTP is unencrypted. Only enable it if the partner cannot use SFTP or FTPS.",
    "form.allowedIps": "Allowed IPs (Advanced)",
    "form.allowedIpsPh": "Leave blank for any IP; comma-separated, e.g. 203.0.113.0/24",
    "form.sshPubKeys": "SSH Public Keys (one per line)",
    "form.sshPubKeysPh": "ssh-ed25519 AAAA... partner@company",
    "form.accountEnabled": "Account enabled",
    "form.partialRuleNotice": "Account {username} was created, but its folder rules failed to save. Fix the folder settings below and retry — no duplicate account will be created.",

    // Partner Handoff Delivery Card
    "handoff.title": "Partner Handoff Card",
    "handoff.subtitle": "Account is ready. Copy the details below to share with your partner.",
    "handoff.warn": "Security notice: This password is shown only once and will be wiped from this page when closed.",
    "handoff.host": "Host",
    "handoff.protocols": "Enabled Protocols",
    "handoff.username": "Username",
    "handoff.password": "Password",
    "handoff.folders": "Assigned Folders",
    "handoff.copyZh": "Copy Chinese Handoff",
    "handoff.copyEn": "Copy English Handoff",
    "handoff.closeDone": "Saved — Close",
    "handoff.copiedZh": "Copied Chinese handoff message",
    "handoff.copiedEn": "Copied English handoff message",
    "handoff.copiedConn": "Copied connection info for {username} (password omitted)",
    "handoff.noProtocol": "No protocols enabled",

    // Partner Detail Drawer
    "drawer.partnerTitle": "Partner Account Details",
    "drawer.xshippingTitle": "Managed by Xshipping (Read-Only)",
    "drawer.xshippingDesc": "This account's password, status, and folder permissions are synced from Xshipping. Make any changes in the Xshipping console.",
    "drawer.sectionOverview": "Overview",
    "drawer.sectionFolders": "Assigned Folders & Permissions",
    "drawer.sectionActions": "Quick Actions & Diagnostics",
    "drawer.sectionDanger": "Danger Zone",
    "drawer.viewLogs": "View recent logins & transfers",
    "drawer.addFolder": "+ Add Folder",
    "drawer.editAccount": "Edit Account",
    "drawer.deleteAccount": "Delete Partner Account",
    "drawer.jobTitle": "Transfer Job Details",
    "drawer.logTitle": "Activity Record Details",
    "drawer.techDetails": "Technical Details (Troubleshooting)",

    // Workspace 1: Folder Rules
    "rules.title": "All Folder Rules",
    "rules.subHint": "Manage partner-visible folders and read/write permissions",
    "rules.searchPh": "Search account, partner folder, or storage folder...",
    "rules.searchAria": "Search folder rules",
    "rules.colAccount": "Partner Account",
    "rules.colFolder": "Partner Folder",
    "rules.colStorage": "Storage Folder",
    "rules.colPerms": "Permissions",
    "rules.colActions": "Actions",
    "rules.empty": "No folder rules configured",
    "rules.emptyDesc": "Add a folder rule to grant a partner access to an upload or download directory.",
    "form.ruleNewTitle": "Add Folder Rule",
    "form.ruleEditTitle": "Edit Folder Rule",
    "form.ruleAccount": "Partner Account",
    "form.ruleVirtualPath": "Partner Folder",
    "form.ruleVirtualPathPh": "e.g. /inbox or /outbox",
    "form.ruleVirtualPathHint": "Folder path visible to the partner after sign-in (starts with /).",
    "form.ruleS3Prefix": "Storage Folder",
    "form.ruleS3PrefixPh": "e.g. partner_a/inbox/",
    "form.ruleS3PrefixHint": "Cannot mount the root bucket or system-reserved namespaces.",
    "form.rulePerms": "Allowed Permissions",

    // Workspace 2: Automated Transfers
    "transfers.flow1": "1. Add partner external server",
    "transfers.flow2": "2. Configure auto-forward or scheduled pulls",
    "transfers.flow3": "3. Monitor delivery status in Transfer Jobs",

    // Targets
    "targets.title": "External Servers",
    "targets.subHint": "Partner SFTP / FTPS / FTP servers for outbound forwarding and scheduled pulls",
    "targets.searchPh": "Search server name, host, or username...",
    "targets.searchAria": "Search external servers",
    "targets.colName": "Server Name",
    "targets.colStatus": "Status",
    "targets.colProto": "Protocol",
    "targets.colAddr": "Host & Port",
    "targets.colAccount": "Login / Remote Folder",
    "targets.colActions": "Actions",
    "targets.empty": "No external servers configured",
    "targets.emptyDesc": "Add a partner's SFTP or FTP server before setting up auto-forwarding or scheduled pulls.",
    "form.targetNewTitle": "Add External Server",
    "form.targetEditTitle": "Edit External Server: {name}",
    "form.targetName": "Server Name",
    "form.targetNamePh": "e.g. Warehouse SFTP, Bank Statements",
    "form.targetProto": "Protocol",
    "form.targetHost": "Server Host (Domain or IP)",
    "form.targetHostPh": "e.g. sftp.partner.com",
    "form.targetPort": "Port",
    "form.targetPortPh": "Leave blank for default (SFTP 22 / FTP 21)",
    "form.targetUser": "Login Username",
    "form.targetUserPh": "Username provided by partner",
    "form.targetPass": "Login Password",
    "form.targetPassPh": "Required for password login",
    "form.targetPassEditPh": "Leave blank to keep existing password",
    "form.targetRemotePath": "Default Remote Folder",
    "form.targetRemotePathPh": "e.g. /upload or /",
    "form.targetFingerprint": "Server Security Fingerprint (Identity Check)",
    "form.targetFingerprintPh": "SHA256:xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "form.targetFingerprintHelp": "How do I get this from the partner?",
    "form.targetFingerprintGuide": "This fingerprint verifies the partner server's identity and prevents spoofing. Copy a message below to send to the partner's IT team, or run the command:",
    "form.targetCopyAskZh": "Copy Chinese Request",
    "form.targetCopyAskEn": "Copy English Request",
    "form.targetCopyKeyscan": "Copy Command",
    "form.targetSshKey": "SSH Private Key (Optional)",
    "form.targetSshKeyPh": "-----BEGIN OPENSSH PRIVATE KEY-----",
    "form.targetSshKeyEditPh": "Saved encrypted; leave blank to keep or paste a new key",
    "form.targetEnabled": "Server enabled",

    // Routes
    "routes.title": "Auto-Forward Rules",
    "routes.subHint": "Automatically forward partner-uploaded files to an external server",
    "routes.searchPh": "Search rule name, account, or filename filter...",
    "routes.searchAria": "Search auto-forward rules",
    "routes.colName": "Rule Name",
    "routes.colStatus": "Status",
    "routes.colSource": "Source Account",
    "routes.colMatch": "Folder / Filename Filter",
    "routes.colTarget": "Destination Server",
    "routes.colActions": "Actions",
    "routes.anyAccount": "Any Partner Account",
    "routes.allFiles": "All files",
    "routes.empty": "No auto-forward rules yet",
    "routes.emptyDesc": "Create a rule to automatically push incoming partner uploads to a downstream server.",
    "form.routeNewTitle": "Add Auto-Forward Rule",
    "form.routeEditTitle": "Edit Auto-Forward Rule: {name}",
    "form.routeName": "Rule Name",
    "form.routeNamePh": "e.g. Forward incoming orders to WMS",
    "form.routeSource": "Source Partner Account",
    "form.routeOrphan": "Deleted account (please reselect)",
    "form.routeOrphanErr": "The original partner account was deleted. Choose a valid account or Any Partner Account before saving.",
    "form.routePathPrefix": "Watched Partner Folder",
    "form.routePathPrefixPh": "e.g. /inbox (blank or / = all folders)",
    "form.routeGlob": "Filename Filter",
    "form.routeGlobPh": "e.g. *.csv or order_*.xml (blank = all files)",
    "form.routeTarget": "Destination External Server",
    "form.routeSubpath": "Destination Subfolder (Optional)",
    "form.routeSubpathPh": "e.g. orders/daily",
    "form.routeEnabled": "Rule enabled",

    // Pulls
    "pulls.title": "Scheduled Pulls",
    "pulls.subHint": "Periodically fetch files from external partner servers into storage",
    "pulls.searchPh": "Search task name, server, or folder...",
    "pulls.searchAria": "Search scheduled pulls",
    "pulls.colName": "Task Name",
    "pulls.colStatus": "Status",
    "pulls.colTarget": "Source Server",
    "pulls.colPaths": "Remote Folder → Storage",
    "pulls.colSchedule": "Schedule / Last Run",
    "pulls.colActions": "Actions",
    "pulls.runNow": "Run Now",
    "pulls.runQueued": "Pull triggered. Refresh shortly to check status.",
    "pulls.neverRun": "Never run",
    "pulls.deleteTag": "Deletes remote file",
    "pulls.empty": "No scheduled pulls configured",
    "pulls.emptyDesc": "Set up a recurring pull to automatically download files hosted on a partner's server.",
    "form.pullNewTitle": "Add Scheduled Pull",
    "form.pullEditTitle": "Edit Scheduled Pull: {name}",
    "form.pullName": "Task Name",
    "form.pullNamePh": "e.g. Fetch Daily Bank Statements",
    "form.pullTarget": "Source External Server",
    "form.pullInterval": "Interval (seconds, minimum 30)",
    "form.pullIntervalPreview": "Schedule: {human}",
    "form.pullRemotePath": "Remote Folder",
    "form.pullRemotePathPh": "e.g. /outbox or /statements",
    "form.pullGlob": "Filename Filter",
    "form.pullGlobPh": "e.g. *.csv (blank = all files)",
    "form.pullS3Prefix": "Save to Storage Folder",
    "form.pullS3PrefixPh": "e.g. bank/statements/",
    "form.pullDeleteAfter": "Delete remote file after successful pull",
    "form.pullDeleteWarn": "Data-loss warning: Enabling this permanently deletes each file from the partner's server after download. Confirm with your partner before turning this on.",
    "form.pullEnabled": "Task enabled",

    // Jobs
    "jobs.title": "Transfer Jobs",
    "jobs.subHint": "Latest 100 outbound and auto-forwarded file deliveries",
    "jobs.searchPh": "Search filename, server, or error...",
    "jobs.searchAria": "Search transfer jobs",
    "jobs.chipAll": "All",
    "jobs.chipFailed": "Failed",
    "jobs.chipPending": "Queued / Sending",
    "jobs.chipSuccess": "Delivered",
    "jobs.colStatus": "Status",
    "jobs.colFile": "File",
    "jobs.colTarget": "Destination",
    "jobs.colRetry": "Attempts / Note",
    "jobs.colTime": "Created",
    "jobs.colActions": "Actions",
    "jobs.retryCount": "{n} retries",
    "jobs.retrySuccess": "Job re-queued for delivery",
    "jobs.empty": "No transfer jobs found",
    "jobs.emptyDesc": "Auto-forwarded and manually sent file deliveries will appear here.",
    "form.jobNewTitle": "Send File Manually",
    "form.jobTarget": "Destination External Server",
    "form.jobSourceKey": "Storage File Path",
    "form.jobSourceKeyPh": "e.g. partner_a/outbox/report.csv",
    "form.jobRemoteName": "Destination Filename (Optional)",
    "form.jobRemoteNamePh": "Leave blank to keep original filename",
    "form.jobRemoteSubpath": "Destination Subfolder (Optional)",
    "form.jobRemoteSubpathPh": "e.g. incoming/2026",

    // Workspace 3: Security & Logs
    "logs.title": "Activity & Transfer Logs",
    "logs.totalHint": "{total} records",
    "logs.searchPh": "Search account, IP, path, or keyword...",
    "logs.searchAria": "Search activity and transfer logs",
    "logs.chipAll": "All Activity",
    "logs.chipFail": "Failures Only",
    "logs.chipPartner": "Partner Transfers",
    "logs.chipAdmin": "Admin Actions",
    "logs.colTime": "Time",
    "logs.colActor": "Account / Protocol",
    "logs.colAction": "Action",
    "logs.colPath": "Path / Summary",
    "logs.colResult": "Result",
    "logs.colActions": "Details",
    "logs.empty": "No matching activity records",
    "logs.emptyDesc": "Try clearing your search query or switching the filter chips above.",
    "logs.detailIp": "Source IP",
    "logs.detailSize": "File Size",
    "logs.detailProtocol": "Protocol",
    "logs.detailMsg": "Details",
    "logs.jumpBanIp": "Open Blocked IPs",

    // IP Bans
    "bans.title": "Blocked IPs",
    "bans.subHint": "5 consecutive failed logins trigger automatic temporary blocking; manual updates apply immediately",
    "bans.searchPh": "Search blocked IP or reason...",
    "bans.searchAria": "Search blocked IPs",
    "bans.viewerIpBanner": "Your current IP is {ip}. Self-blocking is disabled to prevent locking yourself out.",
    "bans.selfBanError": "You cannot block your own current IP ({ip}), as it would immediately lock you out of this console.",
    "bans.truncated": "Showing the latest {shown} of {total} blocked IPs. Use search to locate a specific address.",
    "bans.colIp": "IP Address",
    "bans.colType": "Type / Failures",
    "bans.colExpire": "Expires",
    "bans.colReason": "Reason",
    "bans.colActions": "Actions",
    "bans.autoLevel": "Auto Protection (Lv.{level})",
    "bans.manualType": "Manual Block",
    "bans.failCount": "{n} failures",
    "bans.unban": "Unblock",
    "bans.unbanned": "Unblocked {ip}",
    "bans.empty": "No IPs are currently blocked",
    "bans.emptyDesc": "All legitimate connections are allowed. Click Block IP above if you need to block abusive traffic.",
    "form.banNewTitle": "Block IP Address",
    "form.banSelfWarn": "Warning: Blocking an IP stops it from reaching both the file gateway and this admin console. Your current IP is {ip} — do not block your own or office IP.",
    "form.banIp": "IP Address to Block",
    "form.banIpPh": "e.g. 203.0.113.10 or 2001:db8::1",
    "form.banDuration": "Block Duration",
    "form.banReason": "Reason",
    "form.banReasonPh": "e.g. Brute-force attempts or abusive scanning",
    "form.banDefaultReason": "Manually blocked",
    "dur.10m": "10 minutes",
    "dur.1h": "1 hour (Recommended)",
    "dur.24h": "24 hours",
    "dur.7d": "7 days",
    "dur.30d": "30 days",
    "dur.perm": "Permanent",

    // Workspace 4: Settings - Admin & Passkeys
    "admin.title": "Admin Sign-In Credentials",
    "admin.badgeDefault": "Default Token",
    "admin.badgeCustom": "Custom Credentials Active",
    "admin.badgeChecking": "Checking",
    "admin.updatedAt": "Last updated: {time}",
    "admin.userLabel": "Current Admin Username",
    "admin.passLabel": "New Admin Password (min 10 chars; blank to keep current)",
    "admin.passPh": "Leave blank to keep current password",
    "admin.saveBtn": "Save Admin Credentials",
    "admin.saved": "Admin credentials saved. Use them next time you sign in.",
    "admin.userCopied": "Copied admin username",
    "admin.userRegenOk": "Generated a new admin username. Click Save Admin Credentials to apply.",
    "admin.securitySummary": "Security details (Optional)",
    "admin.securityDetail": "Admin usernames include an anti-guessing check code. Passwords are salted, hashed, and encrypted at rest, and cleared from the page when you navigate away.",

    "passkey.title": "Biometric / Passkey Devices",
    "passkey.subHint": "Register Touch ID, Face ID, Windows Hello, or a security key for passwordless sign-in",
    "passkey.colName": "Device Name",
    "passkey.colCreated": "Added",
    "passkey.colLastUsed": "Last Sign-In",
    "passkey.colTech": "Device Info",
    "passkey.colActions": "Actions",
    "passkey.neverUsed": "Never used",
    "passkey.empty": "No passkey devices registered",
    "passkey.emptyDesc": "Add this device to sign in with your fingerprint or face instead of typing a password.",
    "form.passkeyNewTitle": "Add Passkey Device",
    "form.passkeyName": "Device Label",
    "form.passkeyNamePh": "e.g. Work MacBook, iPhone, YubiKey",
    "form.passkeyDefaultName": "My Passkey Device",
    "passkey.registerOk": "Passkey device added",
    "passkey.deleteOk": "Passkey device removed",

    // Workspace 4: Settings - Ports & Network
    "ports.title": "Gateway Ports & Network",
    "ports.opsBadge": "Operations",
    "ports.summaryDesc": "Ports are locked in read-only mode to prevent accidental service interruption. Unlock only during a low-traffic maintenance window.",
    "ports.unlockBtn": "Modify Ports",
    "ports.cancelEditBtn": "Cancel Edit",
    "ports.refreshFwBtn": "Verify Firewall",
    "ports.saveBtn": "Save & Apply",
    "ports.sftpService": "SFTP Service",
    "ports.ftpService": "FTP / FTPS Service",
    "ports.pasvRange": "FTP Passive Data Range",
    "ports.reloadPort": "Internal Sync Port (Locked)",
    "ports.serviceOn": "Enabled · Port {port}",
    "ports.serviceOff": "Disabled",
    "ports.fwStatus": "Cloud Firewall Sync",
    "ports.fwLinked": "Synced",
    "ports.fwUnlinked": "Not Configured",
    "ports.fwChecking": "Checking",
    "ports.fwRefreshed": "Firewall rules verified",
    "ports.enableSftp": "Enable SFTP service",
    "ports.enableFtp": "Enable FTP / FTPS service",
    "ports.sftpPortLabel": "SFTP Port",
    "ports.ftpPortLabel": "FTP / FTPS Port",
    "ports.reloadLockedLabel": "Internal Management & Sync Port (Locked 8443)",
    "ports.pasvStart": "Passive Start Port",
    "ports.pasvEnd": "Passive End Port",
    "ports.pasvCount": "{n} ports (max 10)",
    "ports.pasvInvalid": "Invalid range or exceeds 10-port limit",
    "ports.confirmTitle": "Apply Production Port Changes?",
    "ports.confirmDesc": "This updates the cloud firewall and gracefully restarts the gateway. Active SFTP/FTP transfers may be interrupted. Review the changes below:",
    "ports.confirmBtn": "Confirm & Restart Gateway",
    "ports.confirmNoChange": "No port settings changed. Gateway restart is not needed.",
    "ports.drainTitle": "Switching ports & draining active connections...",
    "ports.drainDesc": "Draining connections up to {total}s (~{remain}s remaining). The console automatically checks every 5s until live ports match — please do not submit again.",
    "ports.drainVerifyNow": "Verify Now",
    "ports.drainReady": "New ports are live and obsolete firewall rules have been pruned.",
    "ports.drainPrunedNoTitle": "New ports are live, but firewall cleanup needs attention",
    "ports.drainPrunedNo": "New ports are live, but obsolete cloud firewall rules could not be pruned automatically — click Verify Now to retry or check UpCloud Firewall.",
    "ports.drainTimeout": "Verification timed out. Click Verify Now to check the live port state.",
    "ports.verifyNotReady": "Gateway is still starting or live ports do not match yet (status: {status}). Please verify again shortly.",
    "ports.fwErrBadge": "Firewall Error",
    "ports.errNoneEnabled": "At least one of SFTP or FTP/FTPS must be enabled.",
    "ports.errPortConflict": "SFTP, FTP, and locked internal port 8443 cannot collide.",
    "ports.errReservedPort": "System reserved ports (22, 25, 53, 80, 443, 26379) cannot be used.",
    "ports.errPasvRange": "Passive ports must be 1024–65535, start <= end, and at most 10 consecutive ports.",
    "ports.rollbackTitle": "Port update did not complete — review status",
    "login.errMissing": "Please enter your admin username and password.",
    "login.errMissingPass": "Please enter your admin password.",
    "admin.userUnconfiguredPh": "Not set yet — click Regenerate on the right",
    "common.partialLoadWarn": "Some data failed to load. Available sections are shown — click Refresh to retry.",
    "ports.fwRulesSummary": "Managed Cloud Firewall Rules (Operations Reference)",
    "ports.fwColPos": "Pos",
    "ports.fwColProto": "Protocol",
    "ports.fwColPort": "Port Range",
    "ports.fwColComment": "Rule Label",
    "ports.fwEmpty": "No managed firewall rules loaded yet. Click Verify Firewall to check.",

    // Confirmation Dialogs
    "confirm.disableTitle": "Disable this production item?",
    "confirm.disableDesc": "Disabling \"{name}\" takes effect immediately and pauses related file transfers. You can re-enable it anytime.",
    "confirm.disableBtn": "Disable",
    "confirm.deleteTitle": "Permanently delete this item?",
    "confirm.deleteDesc": "Deleting \"{name}\" cannot be undone. Make sure no active workflow depends on it.",
    "confirm.deleteBtn": "Delete",
    "confirm.unbanTitle": "Unblock this IP address?",
    "confirm.unbanDesc": "{ip} will immediately regain access to the file gateway and console.",
    "confirm.unbanBtn": "Unblock",
    "confirm.passkeyDeleteDesc": "Removing \"{name}\" disables biometric sign-in from this device.",

    // Humanizer labels
    "perm.list": "List",
    "perm.read": "Download",
    "perm.write": "Upload",
    "perm.mkdir": "New Folder",
    "perm.rename": "Rename",
    "perm.delete": "Delete",

    "status.pending": "Queued",
    "status.running": "Sending",
    "status.success": "Delivered",
    "status.failed": "Failed",
    "status.ok": "Success",
    "status.denied": "Denied",
    "status.error": "Error",
    "status.enabled": "Active",
    "status.disabled": "Disabled",
    "status.active": "Active",
    "status.expired": "Expired",

    "action.login": "Sign in",
    "action.logout": "Sign out",
    "action.cookie_auth": "Session check",
    "action.bearer_auth": "Token check",
    "action.upload": "Upload file",
    "action.download": "Download file",
    "action.delete": "Delete file",
    "action.rmdir": "Remove folder",
    "action.mkdir": "Create folder",
    "action.rename": "Rename",
    "action.list": "List folder",
    "action.deliver": "Deliver file",
    "action.pull": "Scheduled pull",
    "action.inbound_quarantine": "Quarantine file",
    "action.ip_ban": "Block IP",
    "action.ip_unban": "Unblock IP",
    "action.ports_update": "Update ports",
    "action.admin_auth_update": "Update admin auth",
    "action.passkey_register": "Add passkey",
    "action.passkey_delete": "Remove passkey",
    "action.user_create": "Create partner",
    "action.user_update": "Update partner",
    "action.user_delete": "Delete partner",
    "action.rule_create": "Add folder rule",
    "action.rule_update": "Update folder rule",
    "action.rule_delete": "Delete folder rule",
    "action.target_create": "Add external server",
    "action.target_update": "Update external server",
    "action.target_delete": "Delete external server",
    "action.route_create": "Add auto-forward",
    "action.route_update": "Update auto-forward",
    "action.route_delete": "Delete auto-forward",
    "action.pull_create": "Add scheduled pull",
    "action.pull_update": "Update scheduled pull",
    "action.pull_delete": "Delete scheduled pull",
    "action.pull_run": "Run pull now",
    "action.job_create": "Send file manually",
    "action.job_retry": "Retry transfer job",

    // Templates
    "tpl.fingerprintAsk": "Hi team, to securely connect to your SFTP server ({host}:{port}) and prevent spoofing, could you share your server's SSH Host Key fingerprint (SHA256 format, e.g. SHA256:xxxx)? Your IT team can retrieve it via `ssh-keyscan -p {port} {host} | ssh-keygen -lf -`. Thank you!",
    "tpl.handoffHeader": "[File Transfer Access Details]",
    "tpl.handoffPartner": "Partner: {note}",
    "tpl.handoffHost": "Host: {host}",
    "tpl.handoffProtocols": "Enabled Protocols:",
    "tpl.handoffUser": "Username: {username}",
    "tpl.handoffPass": "Password: {password}",
    "tpl.handoffPassOmitted": "(Password omitted for security; use the password shared during onboarding)",
    "tpl.handoffFolders": "Assigned Folders & Permissions:",
    "tpl.handoffNoFolder": "  - No folders assigned yet; please contact operations",
    "tpl.handoffFooter": "If you encounter any connection issue, please share a screenshot and your outbound IP address.",

    // Interval units
    "interval.sec": "Every {n}s",
    "interval.min": "Every {n} min",
    "interval.minSec": "Every {m}m {s}s",
    "interval.hour": "Every {n} hr",
    "interval.hourMin": "Every {h}h {m}m",
    "interval.day": "Every {n} days",
    "interval.dayExact": "Daily",

    // Balanced Ops View & Diagnostic Details Mode
    "diag.toggleLabel": "Diagnostics",
    "diag.toggleTip": "Show short IDs, raw status/action codes, Xshipping metadata, and auto-open drawer technical details & JSON",
    "diag.enabledToast": "Diagnostic details enabled",
    "diag.disabledToast": "Switched back to balanced view",
    "diag.copiedId": "Copied full ID: {id}",
    "diag.copiedIp": "Copied IP: {ip}",
    "diag.copiedFp": "Copied SSH host key fingerprint",
    "diag.copiedJson": "Copied sanitized JSON",
    "diag.moreIps": "+{n} more",
    "diag.expandText": "Show full",
    "diag.collapseText": "Collapse",
    "diag.techSectionSummary": "Technical Details & Raw JSON",
    "diag.jsonTitle": "Sanitized Payload (JSON)",
    "diag.copyJson": "Copy JSON",
    "diag.jsonSafeHint": "Allowlisted diagnostic fields only (SSH key comments stripped). Redact before sharing externally.",
    "diag.fieldId": "Record ID (UUID)",
    "diag.fieldCreatedIso": "Created (ISO / ms)",
    "diag.fieldUpdatedIso": "Updated (ISO / ms)",
    "diag.fieldBindingId": "External Binding ID",
    "diag.fieldFencingRev": "Fencing Revision",
    "diag.fieldManagedEnv": "Managed Env",
    "diag.fieldStoragePrefix": "Raw Storage Prefix",
    "targets.authPass": "Password",
    "targets.authKey": "SSH Key",
    "targets.authBoth": "Password + Key",
    "targets.authNone": "No Credentials",
    "targets.tempRename": ".part Atomic",
    "targets.fpMissing": "No SSH Fingerprint",
    "targets.fpCopyTip": "Click to copy full SSH fingerprint",
    "pulls.nextPaused": "Schedule paused",
    "pulls.nextDue": "Due shortly",
    "pulls.nextOverdue": "Pending (overdue)",
    "pulls.nextAt": "Next: {time}",
    "jobs.nextRetryDue": "Retrying shortly",
    "jobs.nextRetryAt": "Next retry: {time}",
    "jobs.subpathLabel": "Subpath: {subpath}",
    "logs.exactFilterAria": "Active exact log filters",
    "logs.exactFilterPrefix": "Exact filter:",
    "logs.exactUserTag": "Account = {val}",
    "logs.exactIpTag": "Source IP = {val}",
    "logs.clearExact": "Clear",
    "logs.filterByUserTip": "Click to filter logs by exact account",
    "logs.filterByIpTip": "Click to filter logs by exact source IP",
    "logs.banThisIp": "Block This IP",
    "logs.selfIpDisabled": "Current Office IP (Protected)",
    "logs.alreadyBanned": "Already Blocked (View)",
    "logs.banFromLogReason": "From log triage ({action} / {user})",
    "form.banPrivateWarn": "High-risk warning: {ip} is a loopback or private/LAN address. Blocking it may affect internal administrators or shared office connections.",
    "ports.reloadBtn": "Probe & Reload Gateway",
    "ports.reloading": "Reloading...",
    "ports.reloadOk": "Gateway reloaded: {users} accounts in memory (incl. disabled), {bans} active IP bans",
    "ports.reloadMismatch": "Gateway reloaded, but live listening ports differ from DB config ({status})",
    "ports.reloadUnreachable": "Could not reach gateway reload port ({status})",
    "ports.liveStatusLabel": "Gateway Live State",
    "ports.liveUnchecked": "Not probed yet",
    "ports.liveReady": "Ports match · Healthy",
    "ports.liveMismatch": "Port mismatch",
    "ports.liveUnreachable": "Unreachable",
    "ports.liveUsersLabel": "In-Memory Accounts (incl. disabled)",
    "ports.liveBansLabel": "In-Memory Bans",
    "ports.liveCheckedAt": "Last Probed",
    "ops.cockpitAria": "Live Gateway Health & Queue Telemetry",
    "ops.gwCardTitle": "Gateway Runtime",
    "ops.gwOnline": "Online & Ready",
    "ops.gwDraining": "Graceful Draining",
    "ops.gwNotReady": "Starting Up",
    "ops.gwUnreachable": "Gateway Unreachable",
    "ops.gwUptime": "Uptime {time}",
    "ops.gwConns": "Active Conns: Proto {proto} · API {https}",
    "ops.gwPassive": "Passive IP: {host}",
    "ops.secCardTitle": "SSH Fingerprint & TLS Cert",
    "ops.sshFpCopyTip": "Copy this gateway's SSH Host Key SHA-256 fingerprint for partner verification",
    "ops.sshFpMissing": "SSH fingerprint unavailable",
    "ops.sshFpCopied": "Copied gateway SSH host key fingerprint",
    "ops.certDays": "Cert expires in {days}d ({cn})",
    "ops.certExpired": "Cert EXPIRED ({cn})",
    "ops.certUnknown": "Cert info pending",
    "ops.selfGuard": "Self-Loop Guard: {ips} IPs{tls}",
    "ops.selfGuardTls": " + TLS Guard",
    "ops.xqCardTitle": "xqueued Inbound Queues",
    "ops.xqQueueName": "Queue: {name}",
    "ops.xqEnabled": "Enabled",
    "ops.xqDisabled": "Disabled ({reason})",
    "ops.xqUnconfigured": "Unconfigured",
    "ops.xqUnprobed": "Pending probe",
    "ops.xqCounts": "OK {ok} · Failed {fail} · Dropped {drop} · In-Flight {inflight}",
    "ops.xqLastOk": "Last OK: {time}",
    "ops.xqLastErr": "Last Err: {status} {code} {reason}",
    "ops.capCardTitle": "Xshipping Memory & Pools",
    "ops.memUsage": "Memory Budget: {used} / {limit}",
    "ops.poolProd": "Prod Data Pool",
    "ops.poolStg": "Staging Data Pool",
    "ops.poolCtrl": "Control Pools",
    "ops.poolCpu": "CPU Blocking Pool",
    "ops.pulse24h": "24h Pulse: {ok} transfers OK / {fail} failed · {scan} scanner hits blocked",
    "ops.probeNow": "Refresh Live",
    "partners.colLastActive": "Last Active",
    "partners.neverActive": "Never",
    "partners.credWarnBadge": "⚠ No Credentials",
    "partners.credWarnTip": "This account is enabled with neither a password nor an SSH public key — partners cannot log in",
    "sub.transfers-mft": "Xshipping MFT Activity",
    "mft.title": "Xshipping Managed MFT Activity",
    "mft.subHint": "Live audit trail of Xshipping outbound pushes, ACK pulls, remote ACKs, inbound archives, and self-loop/policy blocks",
    "mft.searchPh": "Search carrier host, filename, binding ID, or error code...",
    "mft.searchAria": "Search Xshipping MFT activity",
    "mft.viewAllLogs": "Open in Full Logs",
    "mft.colActor": "Env / Binding",
    "mft.colTarget": "Target / File Path",
    "mft.empty": "No Xshipping MFT audit records yet",
    "mft.emptyDesc": "Outbound carrier pushes, ACK pulls, and inbound archive events from Xshipping will appear here automatically.",
    "pulls.historyBtn": "History",
    "pulls.historyTitle": "Pull History: {name}",
    "pulls.historyEmpty": "No files have been pulled by this schedule yet",
    "pulls.historyTotal": "{total} files pulled in total (showing latest {shown})",
    "logs.chipClean": "All (No Scanner Noise)",
    "logs.chipTransfers": "File Transfers Only",
    "logs.chipXshipping": "Xshipping MFT",
    "logs.chipAuth": "Logins & Scanners",
    "logs.chipAllRaw": "All Raw",
    "logs.protoAll": "All Protocols",
    "logs.protoAria": "Filter by protocol",
    "logs.rangeAll": "All Time",
    "logs.range1h": "Last 1 Hour",
    "logs.range24h": "Last 24 Hours",
    "logs.range7d": "Last 7 Days",
    "logs.range30d": "Last 30 Days",
    "logs.rangeAria": "Filter by time range",
    "logs.colSize": "Size",
    "logs.exportBtn": "Export CSV",
    "logs.exportScoped": "Export Filtered ({n})",
    "logs.exportStarted": "Started CSV export for current filter (up to 1,000 rows)",
    "logs.loading": "Loading activity records...",
    "logs.filteredHint": "Showing {shown} filtered · {grand} total",
    "logs.clearAllFilters": "Clear All Filters",
    "logs.sumTransfers24h": "24h File Transfers: {ok} OK / {fail} failed",
    "logs.sumXshipping24h": "Xshipping MFT: {ok} OK / {fail} failed",
    "logs.sumScanner24h": "Scanner Hits Blocked: {n}",
    "action.outbound_push": "Xshipping Outbound Push",
    "action.outbound_pull_ack": "Xshipping Pull ACK",
    "action.outbound_ack_remote": "Xshipping Remote ACK",
    "action.inbound_download": "Xshipping Inbound Download",
    "action.inbound_ack": "Xshipping Inbound Archive",
    "action.inbound_account_sync": "Xshipping Account Sync",
    "action.policy_block": "Policy / Self-Loop Block",
    "action.ports_verify": "Ports & Firewall Verify",
  },
};

/**
 * Safely serialize JSON for embedding inside an inline <script> tag.
 */
function safeJsonForScript(obj) {
  return JSON.stringify(obj)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

/**
 * Pure client-side JS snippet exposing:
 * - I18N_DICT / window.__I18N_DICT
 * - getLang() / setLang(lang)
 * - t(key, vars, forceLang)
 * - applyI18nDom(root)
 * - humanPerm(p) / humanStatus(s) / humanAction(a) / humanInterval(secs)
 * - translateError(status, rawMsg)
 * - buildFingerprintRequest(lang, host, port)
 * - buildHandoffText(lang, info)
 */
let _cachedI18nClientSource = null;

export function getI18nClientSource() {
  if (_cachedI18nClientSource !== null) return _cachedI18nClientSource;
  _cachedI18nClientSource = `
const I18N_DICT = ${safeJsonForScript(I18N_DICT)};
window.__I18N_DICT = I18N_DICT;

const LANG_STORAGE_KEY = "sftp_gw_lang";

function detectInitialLang() {
  try {
    const saved = localStorage.getItem(LANG_STORAGE_KEY);
    if (saved === "zh" || saved === "en") return saved;
  } catch {}
  try {
    const nav = String(navigator.language || navigator.userLanguage || "zh").toLowerCase();
    return nav.startsWith("zh") ? "zh" : "en";
  } catch {}
  return "zh";
}

let CURRENT_LANG = detectInitialLang();

function getLang() {
  return CURRENT_LANG;
}

function setLang(lang) {
  CURRENT_LANG = lang === "en" ? "en" : "zh";
  try {
    localStorage.setItem(LANG_STORAGE_KEY, CURRENT_LANG);
  } catch {}
  try {
    document.documentElement.lang = CURRENT_LANG === "zh" ? "zh-CN" : "en";
  } catch {}
  return CURRENT_LANG;
}

function t(key, vars, forceLang) {
  const lang = forceLang === "zh" || forceLang === "en" ? forceLang : CURRENT_LANG;
  const dict = I18N_DICT[lang] || I18N_DICT.zh;
  let tpl = Object.prototype.hasOwnProperty.call(dict, key)
    ? dict[key]
    : (Object.prototype.hasOwnProperty.call(I18N_DICT.zh, key) ? I18N_DICT.zh[key] : key);
  if (vars && typeof vars === "object") {
    tpl = String(tpl).replace(/\\{([a-zA-Z0-9_]+)\\}/g, function (_, k) {
      return vars[k] !== undefined && vars[k] !== null ? String(vars[k]) : "";
    });
  }
  return tpl;
}

function applyI18nDom(root) {
  const scope = root || document;
  scope.querySelectorAll("[data-i18n]").forEach(function (el) {
    const k = el.getAttribute("data-i18n");
    if (k) el.textContent = t(k);
  });
  scope.querySelectorAll("[data-i18n-placeholder]").forEach(function (el) {
    const k = el.getAttribute("data-i18n-placeholder");
    if (k) el.setAttribute("placeholder", t(k));
  });
  scope.querySelectorAll("[data-i18n-aria]").forEach(function (el) {
    const k = el.getAttribute("data-i18n-aria");
    if (k) el.setAttribute("aria-label", t(k));
  });
  scope.querySelectorAll("[data-i18n-title]").forEach(function (el) {
    const k = el.getAttribute("data-i18n-title");
    if (k) el.setAttribute("title", t(k));
  });
}

function humanPerm(p, forceLang) {
  const norm = String(p || "").trim().toLowerCase();
  const key = "perm." + norm;
  const res = t(key, null, forceLang);
  return res === key ? norm : res;
}

function humanStatus(s, forceLang) {
  const norm = String(s || "").trim().toLowerCase();
  const key = "status." + norm;
  const res = t(key, null, forceLang);
  return res === key ? (norm || t("common.unknown", null, forceLang)) : res;
}

function humanAction(a, forceLang) {
  const norm = String(a || "").trim().toLowerCase();
  const key = "action." + norm;
  const res = t(key, null, forceLang);
  return res === key ? (norm || "-") : res;
}

function humanInterval(secs, forceLang) {
  const n = Math.max(1, Math.round(Number(secs) || 0));
  if (n < 60) return t("interval.sec", { n: n }, forceLang);
  if (n < 3600) {
    const m = Math.floor(n / 60);
    const s = n % 60;
    return s === 0 ? t("interval.min", { n: m }, forceLang) : t("interval.minSec", { m: m, s: s }, forceLang);
  }
  if (n < 86400) {
    const h = Math.floor(n / 3600);
    const m = Math.floor((n % 3600) / 60);
    return m === 0 ? t("interval.hour", { n: h }, forceLang) : t("interval.hourMin", { h: h, m: m }, forceLang);
  }
  if (n === 86400) return t("interval.dayExact", null, forceLang);
  const d = Math.round(n / 86400);
  return t("interval.day", { n: d }, forceLang);
}

function shellQuote(arg) {
  return "'" + String(arg || "").replace(/'/g, "'\\\\''") + "'";
}

function buildFingerprintRequest(lang, host, port) {
  const rawHost = String(host || "sftp.partner.com").trim() || "sftp.partner.com";
  const safeHost = /^[a-zA-Z0-9\\[][a-zA-Z0-9._:\\-\\[\\]]{0,252}$/.test(rawHost) ? rawHost : shellQuote(rawHost);
  const portNum = parseInt(String(port || "22").trim(), 10);
  const safePort = Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535 ? String(portNum) : "22";
  return t("tpl.fingerprintAsk", { host: safeHost, port: safePort }, lang);
}

function buildHandoffText(lang, info) {
  const L = lang === "en" ? "en" : "zh";
  const data = info || {};
  const lines = [t("tpl.handoffHeader", null, L)];
  if (data.note) lines.push(t("tpl.handoffPartner", { note: data.note }, L));
  lines.push(t("tpl.handoffHost", { host: data.host || "" }, L));
  lines.push(t("tpl.handoffProtocols", null, L));
  const protoLines = Array.isArray(data.protocolLines) ? data.protocolLines : [];
  if (protoLines.length) {
    protoLines.forEach(function (pl) { lines.push("  - " + pl); });
  } else {
    lines.push("  - " + t("handoff.noProtocol", null, L));
  }
  lines.push(t("tpl.handoffUser", { username: data.username || "" }, L));
  if (data.password) {
    lines.push(t("tpl.handoffPass", { password: data.password }, L));
  } else {
    lines.push(t("tpl.handoffPass", { password: t("tpl.handoffPassOmitted", null, L) }, L));
  }
  lines.push(t("tpl.handoffFolders", null, L));
  const folders = Array.isArray(data.folders) ? data.folders : [];
  if (folders.length) {
    folders.forEach(function (f) {
      const permsText = (f.perms || []).map(function (p) { return humanPerm(p, L); }).join(" / ");
      lines.push("  - " + f.virtual_path + (permsText ? " (" + permsText + ")" : ""));
    });
  } else {
    lines.push(t("tpl.handoffNoFolder", null, L));
  }
  lines.push("");
  lines.push(t("tpl.handoffFooter", null, L));
  return lines.join("\\n");
}

function replaceFieldNames(msg, lang) {
  const isEn = lang === "en";
  const map = isEn
    ? {
        s3_prefix: "Storage Folder",
        source_s3_key: "Storage File Path",
        target_id: "External Server",
        ssh_host_key_fingerprint: "Server Security Fingerprint",
        virtual_path: "Partner Folder",
        interval_secs: "Pull Interval",
        target_subpath: "Destination Subfolder",
        remote_subpath: "Destination Subfolder",
        remote_filename: "Destination Filename",
        allowed_ips: "Allowed IPs",
      }
    : {
        s3_prefix: "内部存储目录",
        source_s3_key: "内部存储文件路径",
        target_id: "外部服务器",
        ssh_host_key_fingerprint: "对方服务器安全指纹",
        virtual_path: "合作方文件夹",
        interval_secs: "拉取间隔",
        target_subpath: "目标子目录",
        remote_subpath: "目标子目录",
        remote_filename: "目标文件名",
        allowed_ips: "允许登录的 IP 范围",
      };
  let out = String(msg || "");
  Object.keys(map).forEach(function (k) {
    out = out.replace(new RegExp("\\\\b" + k + "\\\\b", "gi"), map[k]);
  });
  return out;
}

function translateError(status, rawMsg) {
  const lang = CURRENT_LANG;
  const isEn = lang === "en";
  const code = Number(status || 0);
  const raw = String(rawMsg || "").trim();
  const low = raw.toLowerCase();

  // Network / fetch errors
  if (low.includes("failed to fetch") || low.includes("networkerror") || low.includes("load failed")) {
    return isEn
      ? "Network connection interrupted. Check your connection and try again."
      : "网络连接中断，请检查网络后重试。";
  }

  // WebAuthn / Passkey browser errors
  if (low.includes("notallowederror") || low.includes("operation either timed out") || low.includes("user cancelled") || low.includes("aborterror")) {
    return isEn
      ? "Biometric verification was cancelled or timed out. Retry or sign in with your password."
      : "您已取消指纹/面容验证或等待超时，请重试或改用密码登录。";
  }
  if (low.includes("invalidstateerror")) {
    return isEn
      ? "This device is already registered as a passkey."
      : "当前设备已绑定过免密登录，无需重复添加。";
  }
  if (low.includes("securityerror") && low.includes("webauthn")) {
    return isEn
      ? "Passkey verification is not allowed on this domain. Ensure you are using the official HTTPS console URL."
      : "当前域名不允许使用免密验证，请确认通过正式 HTTPS 管理台地址访问。";
  }

  // HTTP 401
  if (code === 401 || low === "unauthorized") {
    if (low.includes("用户名或口令无效") || low.includes("invalid") || low.includes("credential")) {
      return isEn
        ? "Invalid username or password. Please check and try again."
        : "管理员账号或密码不正确，请核对后重试。";
    }
    return isEn
      ? "Your session has expired. Please sign in again."
      : "登录状态已失效，请重新登录。";
  }

  // HTTP 403
  if (code === 403 || low === "bad_origin") {
    if (low.includes("bad_origin")) {
      return isEn
        ? "Request origin check failed. Please refresh the page and try again."
        : "安全来源校验未通过，请刷新页面后重试。";
    }
    if (low.includes("xshipping")) {
      return isEn
        ? "This account is synced from Xshipping and is read-only here. Please edit it in the Xshipping console."
        : "该账号由 Xshipping 自动同步，当前后台为只读状态，请前往 Xshipping 管理台修改。";
    }
    return isEn
      ? "You do not have permission for this action."
      : "当前操作无权限，请核对配置状态。";
  }

  // HTTP 429
  if (code === 429 || low.includes("封禁") || low.includes("rate limit")) {
    return isEn
      ? "Too many failed attempts. Your IP is temporarily blocked — please wait a few minutes and try again."
      : "尝试次数过多，当前 IP 已被临时保护拦截，请稍后再试。";
  }

  // HTTP 409
  if (code === 409 || low.includes("unique constraint") || low.includes("already exists") || low.includes("duplicate")) {
    if (low.includes("ports_concurrent_update") || low.includes("并发修改")) {
      return isEn
        ? "Port settings were modified concurrently by another request. Please refresh and try again."
        : "端口配置已被其他操作并发修改，请刷新后重试。";
    }
    if (low.includes("待执行/运行中投递任务")) {
      return isEn
        ? "This server is still referenced by active routes, pull schedules, or pending/running delivery jobs. Clean them up first."
        : raw;
    }
    if (low.includes("自动路由") || low.includes("拉取任务") || low.includes("referenced")) {
      return isEn
        ? "This server is still used by auto-forward rules or scheduled pulls. Remove those references first."
        : raw;
    }
    if (low.includes("正在运行") || low.includes("已完成")) {
      return isEn
        ? "This transfer job is already running or completed and cannot be retried."
        : "该任务正在发送中或已送达，无需重复重试。";
    }
    if (low.includes("不存在或已停用")) {
      return isEn
        ? "This scheduled pull is disabled or missing. Enable it before running."
        : "该定时拉取任务已停用或不存在，请先启用后再触发。";
    }
    if (low.includes("静默缩短") || low.includes("永久拦截") || low.includes("ban_shorten_blocked")) {
      return isEn
        ? "This IP already has a permanent or longer block. Unblock it first if you intentionally want a shorter duration."
        : raw;
    }
    return isEn
      ? "A record with the same name or path already exists. Please use a different value."
      : "存在重复的名称、账号或路径，请核对并更换后再保存。";
  }

  // HTTP 503 (check BEFORE 502/UpCloud keyword match so 503 UpCloud cred errors stay bilingual 503)
  if (code === 503 || low.includes("service_not_ready") || low.includes("auth_state_unavailable") || low.includes("server_misconfigured")) {
    if (low.includes("service_not_ready")) {
      return isEn
        ? "Gateway is restarting and not ready yet. Wait a few seconds and retry."
        : "传输网关正在启动就绪中，请稍等几秒后重试。";
    }
    if (low.includes("登出") || low.includes("revoke")) {
      return isEn
        ? "Could not revoke the server session right now. Please retry signing out."
        : "退出时服务端会话吊销失败，请稍后重试以确保安全退出。";
    }
    if (low.includes("upcloud") && low.includes("凭据")) {
      return isEn
        ? "Could not load UpCloud firewall credentials. Port update was aborted to avoid firewall drift."
        : "UpCloud 防火墙凭据读取失败，已拒绝修改端口以避免防火墙失步，请稍后重试。";
    }
    if (low.includes("端口配置读取失败")) {
      return isEn
        ? "Could not load current port settings. Update was aborted to avoid overwriting live ports."
        : "当前端口配置读取失败，已拒绝覆盖修改，请稍后重试。";
    }
    return isEn
      ? "Backend service is temporarily unavailable. Please try again in a moment."
      : "后台服务暂时不可用，请稍后重试。";
  }

  // HTTP 502 / UpCloud / Gateway reload
  if (code === 502 || low.includes("upcloud") || low.includes("firewall") || low.includes("rollback")) {
    return isEn
      ? "Gateway or cloud firewall update failed (" + replaceFieldNames(raw, "en") + "). Check the status banner and verify current ports."
      : "网关或云防火墙联动未完成（" + replaceFieldNames(raw, "zh") + "），请查看页面提示条并点击核验当前状态。";
  }

  // HTTP 400 common backend validation messages
  if (low.includes("username is required")) {
    return isEn ? "Please enter a username." : "请填写登录账号。";
  }
  if (low.includes("user_id and virtual_path are required")) {
    return isEn ? "Please choose a partner account and enter a partner folder path." : "请选择合作方账号并填写合作方文件夹路径。";
  }
  if (low.includes("virtual_path is required")) {
    return isEn ? "Please enter a partner folder path (e.g. /inbox)." : "请填写合作方文件夹路径（例如 /inbox）。";
  }
  if (low.includes("name, host, username are required")) {
    return isEn ? "Please fill in Server Name, Server Host, and Login Username." : "请完整填写服务器名称、主机地址和登录账号。";
  }
  if (low.includes("protocol must be sftp, ftps, or ftp")) {
    return isEn ? "Please choose SFTP, FTPS, or FTP as the protocol." : "请选择有效的传输协议（SFTP / FTPS / FTP）。";
  }
  if (low.includes("name and target_id are required")) {
    return isEn ? "Please enter a rule name and choose a destination external server." : "请填写规则名称并选择转发目标服务器。";
  }
  if (low.includes("name, target_id, and s3_prefix are required")) {
    return isEn ? "Please fill in Task Name, Source Server, and Storage Folder." : "请填写任务名称、来源外部服务器和内部存储目录。";
  }
  if (low.includes("target_id and source_s3_key are required")) {
    return isEn ? "Please select a destination server and enter the storage file path." : "请选择目标外部服务器并填写内部存储文件路径。";
  }
  if (low.includes("ssh host key") || low.includes("ssh_host_key_fingerprint")) {
    return isEn
      ? "SFTP servers require a Server Security Fingerprint (SHA256:...). Use the request template above to get it from the partner's IT team."
      : "SFTP 服务器必须填写「对方服务器安全指纹（SHA256:...）」以防冒充，可展开上方提示一键复制话术向对方 IT 索取。";
  }
  if (low.includes("回环地址") || low.includes("云元数据") || low.includes("loopback") || low.includes("metadata")) {
    return isEn
      ? "Localhost or internal cloud metadata addresses cannot be used as external servers."
      : "出于安全限制，不能将本机地址或内部云地址填为外部服务器。";
  }
  if (low.includes("interval_secs")) {
    return isEn ? "Pull interval must be at least 30 seconds." : "定时拉取间隔不能少于 30 秒。";
  }
  if (low.includes("port") && (low.includes("65535") || low.includes("整数"))) {
    return isEn ? "Port must be a valid number between 1 and 65535." : "端口号必须是 1 到 65535 之间的整数。";
  }
  if (low.includes("xshipping/") && (low.includes("s3_prefix") || low.includes("source_s3_key"))) {
    return isEn
      ? "The xshipping/ storage folder is reserved by the system. Please choose another folder name."
      : "xshipping/ 为系统保留存储目录，请更换为其他合作方专属目录名。";
  }
  if (low.includes("s3_prefix") && low.includes("根目录")) {
    return isEn
      ? "Storage Folder cannot be empty or mounted to the root directory. Specify a dedicated subfolder."
      : "内部存储目录不能为空，也不能直接挂载整个根目录，请填写专属子目录。";
  }
  if (low.includes("路径遍历") || low.includes("'..'")) {
    return isEn
      ? "Folder or file path cannot contain '..' or empty path segments."
      : "路径格式无效：不能包含连续斜杠、'.' 或 '..'。";
  }
  if (low.includes("xs_stg_") || low.includes("xs_prd_")) {
    return isEn
      ? "Usernames starting with xs_stg_ or xs_prd_ are reserved for Xshipping synced accounts."
      : "xs_stg_ / xs_prd_ 开头为 Xshipping 自动同步账号保留，请更换其他账号名。";
  }
  if (low.includes("hmac") || low.includes("校验位")) {
    return isEn
      ? "Admin username must be generated by the system button to ensure valid check digits."
      : "管理员账号请通过右侧「重新生成」按钮生成，不可手动随意拼写。";
  }
  if (low.includes("首尾空格")) {
    return isEn
      ? "Admin password cannot start or end with spaces."
      : "管理员新密码不能包含首尾空格。";
  }
  if (low.includes("10 位") || low.includes("at least 10")) {
    return isEn ? "Admin password must be at least 10 characters long." : "管理员新密码长度不能少于 10 位。";
  }
  if (low.includes("ipv4") || low.includes("ipv6")) {
    return isEn ? "Please enter a valid IPv4 or IPv6 address." : "请输入合法的 IPv4 或 IPv6 地址。";
  }
  if (low.includes("不能封禁当前正在使用的本机 ip") || low.includes("self-ban")) {
    return isEn
      ? "You cannot block your current office IP address (would lock you out of the console)."
      : "不能拦截当前正在使用的本机 IP，以免将自己锁在后台门外。";
  }
  if (low.includes("目标主机地址包含非法字符")) {
    return isEn
      ? "Server host contains invalid characters. Enter a valid domain name or IP address only."
      : "目标主机地址包含非法字符，请仅填写域名或 IP。";
  }
  if (low.includes("仍被自动转发规则引用")) {
    return isEn
      ? "This partner account is still referenced by auto-forward rules. Update or delete those rules first."
      : "该合作方账号仍被自动转发规则引用，请先修改或删除对应转发规则后再删除账号。";
  }
  if (low.includes("至少需要启用一项")) {
    return isEn ? t("ports.errNoneEnabled", null, "en") : t("ports.errNoneEnabled", null, "zh");
  }
  if (low.includes("系统保留端口")) {
    return isEn ? t("ports.errReservedPort", null, "en") : raw;
  }
  if (low.includes("端口") && (low.includes("冲突") || low.includes("8443"))) {
    return isEn ? t("ports.errPortConflict", null, "en") : raw;
  }
  if (low.includes("pasv") || low.includes("被动")) {
    return isEn ? t("ports.errPasvRange", null, "en") : raw;
  }

  if (!raw) {
    return isEn
      ? "Request failed (HTTP " + (code || "error") + "). Please retry."
      : "请求未成功（状态码 " + (code || "未知") + "），请稍后重试。";
  }
  return replaceFieldNames(raw, lang);
}
`;
  return _cachedI18nClientSource;
}
