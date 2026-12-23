/**
 * AstrBot Deadman · Complete Bilingual Localization (ZH / EN) ES Module
 *
 * Preserves 100% of existing UI keys while adding:
 * - User-approved 4-tier plugin policy copy + rich hover tooltip breakdowns
 * - 3-mode private chat policy copy + calm AEAD callout + factual Arm status
 * - 40+ plugin manager copy (search, filters, 1-click presets, batch bar, file drawer)
 * - Sticky Save Bar, Rules Jump Rail, Wizard explicit Save, SSE pipeline stages
 * - Structured discovery warning translator `translateWarning(w)` (zero English leaks!)
 * - Full localization for task states, timestamps, Seal badges, and message counts
 */

export const STORAGE_KEY = 'deadman_ui_lang';

const DICT = {
  zh: {
    'meta.title_suffix': '死手开关控制台',
    'common.loading': '连接中…',
    'common.refresh': '刷新',
    'common.save': '保存',
    'common.saving': '保存中…',
    'common.cancel': '取消',
    'common.confirm': '确认',
    'common.close': '关闭',
    'common.copy': '复制',
    'common.copied': '已复制',
    'common.clear': '清空',
    'common.add': '添加',
    'common.edit': '编辑',
    'common.delete': '删除',
    'common.test': '测试',
    'common.enabled': '已启用',
    'common.disabled': '未启用',
    'common.configured': '已配置',
    'common.not_configured': '未配置',
    'common.unknown': '未知',
    'common.none': '无',
    'common.back': '上一步',
    'common.next': '下一步',
    'common.skip': '跳过',
    'common.finish': '完成',
    'common.online': '本机在线',
    'common.offline': '服务离线',
    'common.sync_label': '同步',
    'common.theme_light': '浅色',
    'common.theme_dark': '深色',
    'common.lang_toggle': 'EN',
    'common.show_secret': '显示明文',
    'common.hide_secret': '隐藏明文',
    'common.minutes_per_month': '{mins} 分钟/月',
    'common.free_quota_note': '（GitHub 私有仓免费额度 2,000 分钟/月）',
    'common.days_unit': '天',
    'common.hours_unit': '小时',
    'common.minutes_unit': '分钟',
    'common.items_unit': '项',
    'common.hits_unit': '处命中',

    // Topbar & Navigation
    'nav.overview': '主控台',
    'nav.rules': '规则与周期',
    'nav.seal': '封存与上膛',
    'nav.audit': '隐私核验',
    'nav.wizard': '向导',
    'nav.arch': '原理图',
    'top.mode_drill': '演练模式 · DRILL',
    'top.mode_armed': '已上膛 · ARMED',
    'top.mode_demo': '演示模式 · DEMO',
    'top.mode_locked': '已触发锁定 · LOCKED',
    'top.mode_paused': '已暂停 · PAUSED',
    'top.tasks_label': '任务 {ok}/{total}',
    'top.tasks_na': '任务 --/--',
    'top.pat_ok': 'PAT {days}天',
    'top.pat_warn': 'PAT 剩 {days} 天',
    'top.pat_critical': 'PAT 即将过期',
    'top.pat_expired': 'PAT 已过期',
    'top.pat_title': '点击跳转到令牌管理卡片',
    'top.dirty_title': '有未保存更改',
    'top.refresh_title': '强制刷新本机与云端状态',
    'top.theme_title': '切换深色 / 浅色外观',
    'top.lang_title': '切换界面语言 (中文 / EN)',

    // Critical Banners
    'banner.workflow_title': '云端巡检工作流已停用',
    'banner.workflow_inactivity': 'GitHub Actions 因长期无提交被自动禁用，电脑关机期间云端无法兜底触发。',
    'banner.workflow_manual': '云端 deadman-watch 工作流当前处于手动禁用状态，关机兜底未生效。',
    'banner.workflow_btn': '立即恢复云端工作流',
    'banner.locked_title': '触发后只读锁定已激活',
    'banner.locked_desc': '系统已完成公开触发流程并进入防误覆盖只读锁。若需恢复计时或重新上膛，请显式解除锁定。',
    'banner.locked_btn': '解除触发锁定',
    'banner.demo_title': '当前处于安全演示模式（DEMO）',
    'banner.demo_desc': '所有操作仅在内存模拟运行，不会修改本地数据或访问真实 GitHub 仓库。',
    'banner.offline_title': '本机控制台服务连接中断',
    'banner.offline_desc': '无法访问本地服务，请确认进程仍在运行后点击重试。',
    'banner.offline_btn': '重新连接',
    'banner.public_title': '目标仓库当前为公开状态（PUBLIC）',
    'banner.public_desc': '请注意该仓库对外可见；如需撤回演练请先在 GitHub 将仓库改回 Private。',
    'banner.paused_title': '死手倒计时已暂停',
    'banner.paused_desc': '恢复前不会发送提醒或触发公开序列。',
    'banner.paused_btn': '立即恢复计时',
    'banner.snoozed_title': '当前处于延后宽限期（Snooze）',
    'banner.snoozed_desc': '计时已暂缓至 {until}，到期后自动恢复监控。',

    // Tab 1: Overview / Console
    'overview.eyebrow': 'REMAINING BEFORE RELEASE SEQUENCE',
    'overview.wait_connect': '等待连接本机服务…',
    'overview.reading_state': '正在读取本机心跳与倒计时状态…',
    'overview.stage_active': '监控运行中 · 距离触发尚余安全时间',
    'overview.stage_warning': '已越过提前提醒线 · 请确认状态',
    'overview.stage_confirm': '已达触发线 · 等待确认窗或云端宽限',
    'overview.stage_paused': '监控已暂停 · 倒计时冻结',
    'overview.stage_snoozed': '已延后宽限 · 暂停触发检查',
    'overview.stage_locked': '已触发公开 · 只读锁定中',
    'overview.next_warn': '距提醒 {time}',
    'overview.next_trigger': '距触发 {time}',
    'overview.next_paused': '已暂停',
    'overview.next_locked': '已锁定',
    'overview.clock_sub_tpl': '已空闲 {idle} · 最近活跃 {last}（{source}）',
    'overview.clock_sub_paused': '计时暂停中 · 上次活跃 {last}',
    'overview.clock_sub_locked': '已进入触发后只读保护 · 请使用上方按钮显式解锁',
    'overview.liveness_title': '活跃信号源',
    'overview.signal_os': '本机键鼠',
    'overview.signal_chat': 'AstrBot 对话',
    'overview.signal_mobile': '手机 / 手动',
    'overview.signal_webhook': 'Webhook 保活',
    'overview.signal_off': '未启用',
    'overview.signal_idle_s': '{idle}前',
    'overview.signal_healthy': '正常',
    'overview.signal_unhealthy': '异常',
    'overview.ruler_zero': '0h 归零',
    'overview.ruler_warn': '{h}h 提醒',
    'overview.ruler_trigger': '{h}h 弹{p}窗',
    'overview.ruler_trigger_compact': '{h}h +{p}',
    'overview.ruler_end': '公开',
    'overview.ruler_note': '本机定时自动同步心跳 · 手机 GitHub App 可随时远程重置',
    'overview.phase_normal': '正常活跃区',
    'overview.phase_warn': '提前预警区',
    'overview.phase_final': '触发缓冲期',
    'overview.phase_paused': '已暂停',
    'overview.phase_locked': '已触发锁定',
    'overview.btn_keepalive': '我还在 · 重置计时',
    'overview.btn_keepalive_sub': '立即刷新本机与云端心跳，归零倒计时',
    'overview.btn_pause': '暂停计时',
    'overview.btn_pause_sub': '出差或关机维护前暂停',
    'overview.btn_resume': '恢复计时',
    'overview.btn_resume_sub': '重新启用超时监控与心跳',
    'overview.btn_popup': '预览确认窗',
    'overview.btn_popup_sub': '安全演练 {p} 置顶确认弹窗',

    // Interlock Switch
    'interlock.code': 'ARMING INTERLOCK',
    'interlock.safe_label': 'SAFE · 演练',
    'interlock.armed_label': 'ARMED · 实弹',
    'interlock.locked_label': 'LOCKED · 锁定',
    'interlock.cover_aria': '掀开防误触保护盖',
    'interlock.toggle_aria': '拨动切换上膛状态',
    'interlock.close_cover': '合上保护盖',
    'interlock.title_safe': '当前处于演练模式（SAFE）',
    'interlock.desc_safe': '超时后仅演练提醒与弹窗，不会公开仓库。掀开红黑保护盖并拨动金属开关即可上膛。',
    'interlock.title_armed': '实弹上膛已激活（ARMED）',
    'interlock.desc_armed': '超时且无响应后将自动公开私有仓。随时可掀盖拨回 SAFE 退回演练模式。',
    'interlock.title_locked': '触发后只读锁定中',
    'interlock.desc_locked': '已触发公开流程，联锁开关已锁定。请先通过顶部横幅解除触发锁定。',
    'interlock.toast_open_cover_first': '请先点击掀开防误触保护盖，再拨动开关。',

    // Archive Snapshot Bay
    'archive.title': '封存快照 · latest-backup',
    'archive.encrypted_badge': 'AEAD 已加密',
    'archive.size': '归档体积',
    'archive.cycle': '更新周期',
    'archive.last_backup': '上次更新',
    'archive.scope': '数据适配器',
    'archive.scope_astrbot': 'AstrBot · 白名单 {wl} 群',
    'archive.scope_astrbot_priv': 'AstrBot · {wl} 群 · {priv}',
    'archive.scope_folder': '文件夹 · {mode}',
    'archive.scope_folder_scan': '仅审计',
    'archive.scope_folder_scrub': '自动脱敏',
    'archive.leaks': '隐私核验',
    'archive.sha256': 'SHA-256',
    'archive.btn_sync': '立即更新快照',
    'archive.btn_test_notify': '发测试提醒',
    'archive.link_repo': '私有仓库',
    'archive.link_releases': 'Releases',
    'archive.link_actions': '远程重置 Actions',
    'archive.audit_pass': '核验通过',
    'archive.audit_fail': '核验失败',
    'archive.audit_none': '尚未生成',
    'archive.leaks_clean': '0 残留 ({passed}/{total})',
    'archive.leaks_hits': '发现 {hits} 处风险',
    'archive.cycle_fmt': '每 {days} 天',

    // SSE Log Console & 4-Stage Pipeline
    'log.title': '快照同步实时终端',
    'log.idle': '空闲',
    'log.running': '执行中',
    'log.done': '已完成',
    'log.failed': '失败',
    'log.empty': '点击「立即更新快照」后，脱敏打包、7 项隐私核验与上传进度将在此实时输出。',
    'log.stage.scan': '1. 扫描发现',
    'log.stage.pack': '2. 脱敏打包',
    'log.stage.audit': '3. 7 项核验',
    'log.stage.upload': '4. 上传同步',
    'footer.sealed_tag': 'SEALED NOTE',

    // Rules Jump Rail & Sticky Command Save Bar
    'rules.rail.heading': '配置分区导航',
    'rules.rail.profile': '控制台标识',
    'rules.rail.liveness': '活跃保活源',
    'rules.rail.timing': '周期与巡检',
    'rules.rail.scope': '数据与隐私范围',
    'rules.rail.crypto': 'AEAD 加密',
    'rules.rail.notifications': '通知与联络',
    'rules.rail.proxy': '网络代理',
    'rules.rail.tasks': '后台定时任务',

    'savebar.dirty_count': '{n} 个分区有未保存更改',
    'savebar.section.profile': '标识',
    'savebar.section.liveness': '保活源',
    'savebar.section.timing': '触发周期',
    'savebar.section.scope': '数据与插件',
    'savebar.section.crypto': 'AEAD 加密',
    'savebar.section.notifications': '通知渠道',
    'savebar.section.proxy': '网络代理',
    'savebar.shortcut_hint': 'Ctrl+S',

    // Tab 2: Rules & Schedule
    'rules.profile_title': '控制台标识与外观名称',
    'rules.profile_desc': '自定义顶部栏、提醒通知与封存铭牌中显示的项目与机器人名称。',
    'rules.brand_name': '系统显示名称',
    'rules.bot_name': '机器人 / 归档名称',

    'rules.liveness_title': '活跃保活信号源',
    'rules.liveness_desc': '任一已启用信号检测到你最近活跃，系统即自动顺延倒计时，避免误触发。',
    'rules.os_idle_title': '本机键鼠活动监测（OS Idle）',
    'rules.os_idle_desc': '监测当前电脑的键鼠输入间隔，适合桌面常驻主机。',
    'rules.chat_title': 'AstrBot 主人对话自动保活',
    'rules.chat_desc': '只要你在任意平台（QQ / Telegram / Discord / 微信等）向机器人发消息，系统就自动识别你在线并重置计时，无需打开电脑或网页。',
    'rules.chat_owners_label': '额外主人账号 ID（可选，逗号分隔）',
    'rules.chat_owners_placeholder': '留空则自动从 AstrBot 配置读取管理员列表',
    'rules.wh_keepalive_title': '外部 Webhook 保活接口',
    'rules.wh_keepalive_desc': '允许其他设备通过 POST /api/webhooks/keepalive 携带 Bearer 令牌远程打卡。',

    'rules.timing_title': '触发节奏与云端巡检频率',
    'rules.timing_desc': '所有阈值保存后即刻生效，并同步更新云端心跳与 GitHub Actions 巡检周期。',
    'rules.backup_cycle': '云端快照更新周期',
    'rules.backup_cycle_help': '按设定天数自动脱敏打包并刷新私有 Release，保持归档处于最新状态。',
    'rules.backup_note': '调整天数保存即生效，无需重装定时任务；如关机错过下次开机自动补跑。',
    'rules.warning_hours': '提前提醒时间',
    'rules.warning_hours_help': '连续未操作达到该时长发送预警通知（须小于触发时间）。',
    'rules.trigger_hours': '死手触发时间',
    'rules.trigger_hours_help': '达到该时长后弹出置顶确认窗并进入公开序列。',
    'rules.popup_minutes': '确认窗缓冲时长',
    'rules.popup_minutes_help': '本地置顶确认窗倒计时（最低 0.5 分钟 / 30 秒），期间随时可取消。',
    'rules.cloud_grace': '云端兜底宽限',
    'rules.cloud_grace_help': '本机关机时，云端越过触发线后额外等待的宽限时长。',
    'rules.cloud_interval': '云端 Actions 巡检间隔',
    'rules.cloud_interval_help': '间隔越短关机响应越快，同时消耗更多 GitHub Actions 月度免费额度。',
    'rules.watchdog_note': '已内置 {days} 天防休眠心跳守卫：自动避免 GitHub 在 60 天无提交后禁用定时工作流。',

    'rules.adapter_title': '数据适配器与隐私范围',
    'rules.adapter_desc': '选择要封存的数据来源、群聊白名单、私聊保留策略与第三方插件四档策略。',
    'rules.adapter_astrbot': 'AstrBot 机器人数据',
    'rules.adapter_folder': '通用文件夹归档',
    'rules.astrbot_data_dir': 'AstrBot 数据目录（data_dir）',
    'rules.astrbot_data_placeholder': '例如 C:\\Users\\user\\AstrBot\\data 或 /home/user/AstrBot/data',
    'rules.btn_discover': '自动发现与扫描',
    'rules.discovering': '扫描中…',
    'rules.detected_candidates': '检测到的候选目录：',
    'rules.detected_ver': '检测到版本：{ver} · 群聊 {groups} 个 · 插件 {plugins} 个',
    'rules.whitelist_title': '白名单群聊（保留原群号与群内记录，其余群聊自动匿名化）',
    'rules.whitelist_empty': '尚未设置白名单群聊（全部群聊将自动匿名化）',
    'rules.whitelist_placeholder': '输入群号或群名称，按回车或点击添加',
    'rules.btn_add_group': '添加群聊',
    'rules.plugins_title': '第三方插件 4 档数据处置策略',
    'rules.plugins_default_label': '未识别插件默认策略：',
    'rules.plugins_empty': '点击上方「自动发现与扫描」以识别已安装插件与数据体积。',
    'rules.plugin_col_name': '插件',
    'rules.plugin_col_status': '数据概况',
    'rules.plugin_col_policy': '处置策略',
    'rules.plugin_unknown_badge': '未知插件',
    'rules.plugin_rule_badge': '内置规则',
    'rules.plugin_rule_configured_badge': '规则已配置',
    'rules.folder_source_dir': '待归档源目录',
    'rules.folder_source_placeholder': '例如 /home/user/vault-files 或 D:\\ArchiveSource',
    'rules.folder_deadmanignore': '遵循目录内 .deadmanignore 排除规则',
    'rules.folder_deadmanignore_desc': '语法与 .gitignore 相同，自动排除敏感子目录与临时文件。',
    'rules.folder_pii_mode': '隐私与密钥处理模式',
    'rules.folder_pii_scan': '仅扫描审计（scan_only）',
    'rules.folder_pii_scrub': '自动脱敏并审计（scrub_and_audit）',
    'rules.folder_excludes': '额外排除 Glob 规则（逗号分隔）',
    'rules.folder_excludes_placeholder': '*.log, temp/**, secrets/*',
    'rules.denylist_title': '自定义敏感词黑名单（归档中若命中任意词条则直接中止上传）',
    'rules.denylist_empty': '暂未添加自定义敏感词',
    'rules.denylist_placeholder': '输入手机号、真实姓名、私有域名等敏感词',
    'rules.btn_add_denylist': '添加敏感词',

    // Scope Subtabs (Wizard Compact Mode) & Group Helpers
    'scope.tab_groups': '数据源与群聊',
    'scope.tab_private': '私聊策略',
    'scope.tab_plugins': '插件策略',
    'groups.msgs_count': '{n} 条消息',
    'groups.convs_count': '{n} 个会话',
    'groups.inactive_toggle': '显示已停用平台 / 历史空会话 ({n})',
    'groups.disabled_platform_badge': '已停用平台',
    'groups.inactive_badge': '历史空会话',
    'groups.no_active_groups': '未检测到活跃群聊，可在下方手动添加群号或群名称。',

    // Private Chat 3-Mode Policy (Respecting User Agency, Zero Over-Defense)
    'private.title': '私聊与 WebChat 保留策略',
    'private.desc': '自主决定归档中如何处理私聊对话与记忆；无论哪种模式，API 密钥、管理员密码与本机路径始终强制脱敏。',
    'private.mode.strip_all': '彻底清除所有私聊（默认）',
    'private.mode.strip_all_short': '清除全部私聊',
    'private.mode.whitelist_only': '仅保留白名单私聊',
    'private.mode.whitelist_only_short': '仅留白名单私聊',
    'private.mode.keep_all': '保留全部私聊',
    'private.mode.keep_all_short': '保留全部私聊',
    'private.aead_on': 'AEAD 端到端加密已开启：所保留的私聊仅以密文封存，公开后仅持有口令的亲友可解密查看。',
    'private.aead_off': '当前为未加密公开模式：触发公开后，所保留的私聊记录将在公开仓库中明文可见（API 密钥与本机路径仍自动脱敏）。如需仅限亲友查阅，可随时一键开启 AEAD 加密。',
    'private.aead_no_pass': '已开启 AEAD 加密，但尚未配置解密口令；生成快照前请先前往设置解密口令。',
    'private.aead_enable_btn': '一键开启 AEAD 加密',
    'private.aead_set_pass_btn': '前往设置口令',
    'private.scan_btn': '扫描私聊会话',
    'private.scanning': '正在扫描私聊会话…',
    'private.empty': '尚未扫描到私聊会话，点击「扫描私聊会话」或直接在下方手动添加 UMO / 会话 ID。',
    'private.whitelist_empty_hint': '白名单为空时不会保留任何私聊记录；请勾选下方会话或手动添加。',
    'private.owner_badge': '主人私聊',
    'private.webchat_badge': 'WebChat',
    'private.webchat_toggle': '展开 WebChat 会话 ({n})',
    'private.reveal_id': '显示完整 ID',
    'private.hide_id': '隐藏完整 ID',
    'private.search_placeholder': '搜索私聊昵称、平台或尾号…',
    'private.add_placeholder': '手动添加私聊 UMO（如 onebot_qq:FriendMessage:123456）',
    'private.btn_add': '添加私聊',

    // Private Chat Hover Tooltips
    'private.tooltip.strip_all.title': '彻底清除所有私聊（默认最安全）',
    'private.tooltip.strip_all.body': '删除全部 IM 私聊、WebChat 记录及插件中的私人记忆，仅保留群聊与机器人设定。适合公开分享或无须留存私聊的场景。',
    'private.tooltip.strip_all.meta': '✓ 群聊 · ✗ IM 私聊 · ✗ WebChat · ✓ 强制去密钥',
    'private.tooltip.whitelist_only.title': '仅保留白名单私聊（精准可控）',
    'private.tooltip.whitelist_only.body': '仅保留你显式勾选的私聊会话及对应插件记忆，其余陌生人/未选私聊一律彻底清除并由审计门禁验证零残留。',
    'private.tooltip.whitelist_only.meta': '✓ 群聊 · ✓ 已选私聊 · ✗ 其他私聊 · ✓ 强制去密钥',
    'private.tooltip.keep_all.title': '保留全部私聊（完整留存）',
    'private.tooltip.keep_all.body': '保留所有 IM 私聊、WebChat 线程与插件私聊记忆，方便亲友完整还原陪伴记忆；仍强制清除管理员登录态、API 密钥与本机路径。',
    'private.tooltip.keep_all.meta': '✓ 群聊 · ✓ 全部私聊 · ✓ 全部 WebChat · ✓ 强制去密钥',

    // User-Approved 4-Tier Plugin Policies
    'policy.rule': '规则精准脱敏',
    'policy.rule_short': '规则脱敏',
    'policy.holdback': '仅留插件·不含数据',
    'policy.holdback_short': '仅留插件',
    'policy.generic_scrub': '保留并通用清洗',
    'policy.generic_scrub_short': '通用清洗',
    'policy.exclude': '彻底排除·不备份',
    'policy.exclude_short': '彻底排除',

    // User-Requested Rich Hover Tooltip Explanations for 4-Tier Policies
    'policy.tooltip.rule.title': '规则精准脱敏（推荐）',
    'policy.tooltip.rule.body': '使用该插件专属脱敏规则：保留插件代码、脱敏配置与符合规则的群聊/记忆数据，精准清理敏感表、运行日志与密钥。仅内置规则插件可选。',
    'policy.tooltip.rule.meta': '✓ 代码 · ✓ 脱敏配置 · ✓ 规则净化数据',
    'policy.tooltip.holdback.title': '仅留插件·不含数据（默认最安全）',
    'policy.tooltip.holdback.body': '只打包插件本体代码与脱敏后的配置文件，跳过 plugin_data/ 下的所有运行时数据库与缓存文件。恢复后插件依然可用，且零数据泄露风险。',
    'policy.tooltip.holdback.meta': '✓ 代码 · ✓ 脱敏配置 · ✗ 跳过 plugin_data 数据',
    'policy.tooltip.generic_scrub.title': '保留并通用清洗',
    'policy.tooltip.generic_scrub.body': '打包插件代码、配置及 plugin_data/ 存档数据，并递归扫描清洗其中的密钥、本机路径、黑名单敏感词及未放行私聊，须严格通过 7 项隐私核验。',
    'policy.tooltip.generic_scrub.meta': '✓ 代码 · ✓ 脱敏配置 · ✓ 通用清洗后的数据',
    'policy.tooltip.exclude.title': '彻底排除·不备份',
    'policy.tooltip.exclude.body': '该插件的代码、配置与全部 plugin_data/ 存档均不进入归档，且由审计门禁 2 强制拦截零残留。适合已卸载残留目录或纯本地隐私插件。',
    'policy.tooltip.exclude.meta': '✗ 不含代码 · ✗ 不含配置 · ✗ 不含数据',

    // Additional Key Setting Hover Tooltips
    'tip.orphan_plugin.title': '已卸载插件残留数据',
    'tip.orphan_plugin.body': 'plugins/ 中已无该插件代码与配置，仅在 plugin_data/ 残留旧存档文件。建议设为「彻底排除·不备份」以减小快照体积并避免带出历史旧数据。',
    'tip.inactive_group.title': '已停用平台或历史空会话',
    'tip.inactive_group.body': '来自 AstrBot 中已禁用适配器，或历史遗留的 0 消息匿名会话。默认折叠避免干扰选择；打包时仍会正常脱敏处理。',
    'tip.default_unknown_policy.title': '新安装/未单独配置插件的兜底策略',
    'tip.default_unknown_policy.body': '日后你新安装未知插件但尚未在列表中单独配置时，系统将自动套用此策略。推荐保持「仅留插件·不含数据」。',
    'tip.aead.title': 'AEAD 流式端到端加密',
    'tip.aead.body': '使用高强度 scrypt 密钥派生 + AES-256-GCM 加密归档，并随包附带离线解密脚本 standalone_decrypt.py。关闭则生成公开可直接解压的标准 ZIP。',

    // 40+ Plugin Manager Toolbar, Filters, Presets, Batch Bar & File Drawer
    'plugins.search_placeholder': '搜索插件中文名、简介或插件 ID…',
    'plugins.search_clear': '清空搜索',
    'plugins.preset.recommended': '一键推荐配置',
    'plugins.preset.exclude_orphans': '排除已卸载残留 ({n})',
    'plugins.preset.holdback_unknown': '未知插件全设「仅留插件」',
    'plugins.preset.applied': '已应用预设：更新了 {n} 个插件策略',
    'plugins.preset.noop': '所有插件均已符合该预设，无需变更',
    'plugins.filter.all': '全部',
    'plugins.filter.needs_review': '需确认·有存档',
    'plugins.filter.builtin': '内置规则',
    'plugins.filter.no_data': '无存档插件',
    'plugins.filter.orphan': '已卸载残留',
    'plugins.filter.excluded': '已排除',
    'plugins.batch.select_all': '全选当前筛选 ({n})',
    'plugins.batch.selected': '已选 {n} 项',
    'plugins.batch.apply_prefix': '批量设为：',
    'plugins.batch.restore_rule': '恢复规则脱敏',
    'plugins.batch.clear': '取消选择',
    'plugins.batch.applied': '已批量将 {n} 个插件设为「{policy}」',
    'plugins.batch.rule_partial': '已为 {applied} 个内置规则插件恢复「规则精准脱敏」（跳过 {skipped} 个无内置规则插件）',
    'plugins.badge.orphan': '已卸载残留',
    'plugins.badge.needs_review': '需确认',
    'plugins.badge.no_data': '无存档',
    'plugins.badge.builtin': '内置规则',
    'plugins.badge.excluded': '已排除',
    'plugins.data_empty': '无存档 (0 B)',
    'plugins.data_files_btn': '查看 {n} 个数据文件 · {size}',
    'plugins.data_summary_db': '{n} 库',
    'plugins.data_summary_json': '{n} JSON',
    'plugins.data_summary_media': '{n} 媒体',
    'plugins.data_summary_other': '{n} 文件',
    'plugins.drawer.truncated': '… 另有 {n} 个文件未展开（仅列最大条目，不读取文件内容）',
    'plugins.drawer.no_files': '此插件在 plugin_data/ 下暂无非空文件。',
    'plugins.drawer.effect_rule': '当前策略（规则精准脱敏）：✓ 保留代码与脱敏配置 · ✓ 按内置规则脱敏以下数据',
    'plugins.drawer.effect_holdback': '当前策略（仅留插件·不含数据）：✓ 保留代码与脱敏配置 · ✗ 跳过以下 {size} 运行数据',
    'plugins.drawer.effect_generic_scrub': '当前策略（保留并通用清洗）：✓ 保留代码、配置与以下数据，并递归脱敏 + 7 项核验',
    'plugins.drawer.effect_exclude': '当前策略（彻底排除·不备份）：✗ 代码、配置与以下 {size} 运行数据均不打包',
    'plugins.no_match': '没有符合当前筛选或搜索条件的插件。',
    'plugins.kind.db': 'DB',
    'plugins.kind.json': 'JSON',
    'plugins.kind.media': 'IMG',
    'plugins.kind.archive': 'ZIP',
    'plugins.kind.other': 'FILE',

    // Encryption Card
    'rules.crypto_title': '可选端到端加密归档（AEAD）',
    'rules.crypto_desc': '默认关闭（公开后任何人可直接下载恢复）。开启后归档将使用高强度 AEAD 流式加密，公开后仅持有口令的亲友可解密。',
    'rules.crypto_toggle_title': '启用加密归档模式',
    'rules.crypto_toggle_desc': '开启后每次快照将自动加密并随附离线解密脚本 standalone_decrypt.py。',
    'rules.crypto_pass_label': '归档解密口令',
    'rules.crypto_pass_placeholder': '输入高强度口令（至少 12 位，建议由亲友线下妥善保管）',
    'rules.crypto_save_btn': '安全保存口令',
    'rules.crypto_clear_btn': '清除已存口令',
    'rules.crypto_strength_empty': '未输入',
    'rules.crypto_strength_weak': '较弱（建议 ≥12 位含大小写与数字）',
    'rules.crypto_strength_fair': '中等',
    'rules.crypto_strength_good': '良好',
    'rules.crypto_strength_strong': '高强度',

    // Notifications & Post-Release
    'rules.notify_title': '通知渠道与公开后亲友联络',
    'rules.notify_desc': '支持多渠道本地预警、云端 48h 断电预警、10 平台 Webhook 及公开后亲友通知。',
    'rules.im_title': 'AstrBot IM 消息通知',
    'rules.im_desc': '通过本机 AstrBot OpenAPI 向指定会话 UMO 发送提醒。',
    'rules.im_url': 'AstrBot API 地址',
    'rules.im_umo': '目标会话 UMO',
    'rules.desktop_title': '桌面弹窗通知',
    'rules.desktop_desc': '在操作系统通知栏弹出本地提醒（Windows / macOS / Linux）。',
    'rules.email_title': 'SMTP 邮件通知',
    'rules.email_desc': '通用备用通道；SMTP 密码经系统安全凭据库加密存储。',
    'rules.smtp_host': 'SMTP 服务器',
    'rules.smtp_port': '端口',
    'rules.smtp_user': '登录账号',
    'rules.smtp_from': '发件人地址',
    'rules.smtp_to': '收件人邮箱（逗号分隔）',
    'rules.smtp_security': '传输加密',
    'rules.smtp_sec_ssl': 'SSL / TLS (465)',
    'rules.smtp_sec_starttls': 'STARTTLS (587)',
    'rules.smtp_sec_none': '无加密 (Plain)',
    'rules.smtp_password': 'SMTP 密码 / 授权码',
    'rules.smtp_password_placeholder': '留空保持当前加密密码不变；填写新值将安全加密保存',
    'rules.cloud_prewarn_title': '云端 48h 离线预警',
    'rules.cloud_prewarn_desc': '电脑关机期间，GitHub Actions 达到提前提醒线时自动调用云端 Secret 通道预警。',
    'rules.webhooks_title': '10 平台通用 Webhook 通道',
    'rules.webhooks_add': '新增 Webhook',
    'rules.webhooks_empty': '尚未添加 Webhook（支持 Telegram / Discord / Bark / ServerChan / PushPlus / 飞书 / 钉钉 / 企业微信 / ntfy / 通用）。',
    'rules.contacts_title': '公开后亲友通知名单（Post-Release Trusted Contacts）',
    'rules.contacts_desc': '仅在私有仓库正式转为公开后触发发送，告知亲友如何访问归档与寄语。',
    'rules.contacts_add': '新增联络 Webhook',
    'rules.contacts_empty': '尚未配置公开后亲友 Webhook 联络人。',
    'rules.contacts_emails': '公开后通知邮箱（逗号分隔，复用上方 SMTP）',
    'rules.contacts_emails_placeholder': 'friend@example.com, family@example.com',

    // Proxy Card
    'rules.proxy_title': 'GitHub 网络代理',
    'rules.proxy_desc': '仅作用于 GitHub API、寄语同步与归档上传；本机回环地址始终直连。',
    'rules.proxy_system': '跟随系统代理',
    'rules.proxy_custom': '自定义代理',
    'rules.proxy_direct': '直连',
    'rules.proxy_sys_detect': '系统代理：{val}',
    'rules.proxy_sys_none': '系统代理：未检测到（将直连）',
    'rules.proxy_test_btn': '测试连通性',
    'rules.proxy_url_label': '自定义代理地址',
    'rules.proxy_url_help': '支持 http://、https://、socks5:// 或 socks5h:// 代理协议。',
    'rules.dirty_notice': '有未保存的配置更改',
    'rules.btn_reset': '还原当前值',
    'rules.btn_save': '保存并同步云端',

    // Scheduled Tasks (Fully Localized)
    'rules.tasks_title': '后台定时任务',
    'rules.tasks_desc_win': '管理 Windows Task Scheduler 静默后台任务（定时巡检心跳与周期快照）。',
    'rules.tasks_desc_linux': '管理 Linux systemd user timer / 后台守护进程定时任务。',
    'rules.tasks_desc_mac': '管理 macOS launchd 后台定时任务。',
    'rules.tasks_desc_generic': '管理跨平台后台定时任务或容器守护进程。',
    'rules.tasks_install': '安装 / 修复任务',
    'rules.tasks_uninstall': '卸载任务',
    'rules.tasks_empty': '暂无已注册的后台定时任务。',
    'task.last_run': '上次：{time}',
    'task.next_run': '下次：{time}',
    'task.state.ready': '就绪',
    'task.state.running': '运行中',
    'task.state.active': '活跃',
    'task.state.disabled': '已禁用',
    'task.state.missing': '未安装',
    'task.state.error': '异常',

    // Tab 3: Seal & Arm (Fully Localized Badges + Quick-Fix CTAs)
    'seal.msg_title': '封存寄语（MESSAGE.md）',
    'seal.msg_desc': '公开后呈现在仓库 MESSAGE.md 与 README.md 顶部引用区。',
    'seal.msg_dirty': '未同步',
    'seal.msg_label': '寄语正文',
    'seal.msg_placeholder': '写下希望在归档公开后传达的说明、留言或恢复指引…',
    'seal.msg_chars': '{len} / 4000 字',
    'seal.btn_save_local': '保存本地',
    'seal.btn_save_push': '保存并推送私有仓',
    'seal.preview_label': 'SEALED NOTE · 封存铭牌实时预览',
    'seal.preview_foot': '同步写入 MESSAGE.md 与 README.md 顶部引用区',

    'seal.pat_title': '窄权限 GitHub 访问令牌（Fine-Grained PAT）',
    'seal.pat_desc': '仅需单仓最小权限；令牌加密存本机凭据库，提交后立即清空输入框。',
    'seal.pat_store_ok': '本机凭据：已存 ({src})',
    'seal.pat_store_no': '本机凭据：未配置',
    'seal.pat_secret_ok': '云端 Release Secret：已同步',
    'seal.pat_secret_no': '云端 Release Secret：未同步',
    'seal.pat_guide_summary': '展开 3 步创建窄权限 PAT 指引',
    'seal.pat_step1': '打开 GitHub → Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token。',
    'seal.pat_step2': '在 Repository access 选择 Only select repositories，仅勾选目标私有仓 {repo}。',
    'seal.pat_step3': '在 Repository permissions 开启 Administration (Read & write)、Contents (Read & write) 与 Actions (Read & write)，生成后粘贴到下方。',
    'seal.pat_placeholder': '粘贴 github_pat_...（仅加密存本机，提交即清空）',
    'seal.pat_save_btn': '加密保存令牌',
    'seal.sync_release_secret': '同步 DEADMAN_RELEASE_TOKEN（关机云端自动公开必需）',
    'seal.sync_cloud_notify': '同步云端 48h 预警 Secret（DEADMAN_CLOUD_NOTIFY_JSON）',
    'seal.sync_post_release': '同步公开后亲友通知 Secret（DEADMAN_POST_RELEASE_JSON）',

    'seal.checks_title': '上膛前 4 项就绪核验',
    'seal.checks_desc': '确认各项核验通过后即可进入实弹上膛，随时可安全退回演练模式。',
    'seal.step1_title': '1. 最新快照零泄露隐私核验',
    'seal.step1_btn': '查看核验',
    'seal.step2_title': '2. GitHub 私有仓库在线且保持私有锁定',
    'seal.step2_btn': '检查代理/向导',
    'seal.step3_title': '3. 本机令牌与云端 DEADMAN_RELEASE_TOKEN Secret',
    'seal.step3_btn': '配置令牌',
    'seal.step4_title': '4. 手机 GitHub App 远程重置入口',
    'seal.step4_desc': '外出无电脑时，在手机 GitHub App 打开仓库 Actions → deadman-watch → Run workflow 即可远程重置计时。',
    'seal.step4_check': '已确认手机端远程重置入口',
    'seal.step4_btn': '打开 Actions',
    'seal.badge.private': '私有锁定',
    'seal.badge.public': '已公开',
    'seal.badge.unreachable': '未连接',
    'seal.badge.ready': '就绪',
    'seal.badge.incomplete': '未完成',
    'seal.badge.done': '已确认',
    'seal.badge.todo': '待确认',
    'seal.badge.synced': '已同步',
    'seal.badge.missing': '缺失',
    'seal.badge.pass': '通过',
    'seal.badge.pending': '待核验',
    'seal.btn_arm': '正式上膛…',
    'seal.btn_disarm': '解除上膛（退回演练）',
    'seal.footer_safe_title': '当前处于演练模式（DRILL）',
    'seal.footer_safe_desc': '演练期间不会触发仓库公开，确认 4 项清单后可启用正式上膛。',
    'seal.footer_armed_title': '当前已正式上膛（ARMED）',
    'seal.footer_armed_desc': '超时且无响应将执行公开序列；可随时解除上膛退回演练。',

    // Tab 4: Audit
    'audit.wait_title': '等待加载隐私核验报告…',
    'audit.wait_sub': '尚未检测到归档核验记录，请在主控台点击「立即更新快照」生成。',
    'audit.pass_title': '全部隐私核验门禁已通过（零泄露）',
    'audit.pass_sub': '所有文本、配置与 SQLite 数据库已逐项排查，确认无敏感残留。',
    'audit.fail_title': '隐私核验发现风险项（已阻断上传）',
    'audit.fail_sub': '严格故障关闭（Fail-Closed）机制已生效：本地风险归档已被自动隔离或销毁。',
    'audit.time_label': '核验时间：{time}',
    'audit.encrypted_yes': 'AEAD 已加密',
    'audit.encrypted_no': '明文标准 ZIP',
    'audit.total_hits_label': '总命中：{hits}',
    'audit.coverage_title': '扫描覆盖与归档完整性指纹',
    'audit.coverage_desc': '任何一项隐私门禁不通过都将立即中止打包与云端上传。',
    'audit.stat_files': '扫描文件总数',
    'audit.stat_files_unit': '文本 / 配置 / 代码',
    'audit.stat_sqlite': 'SQLite 数据库',
    'audit.stat_sqlite_unit': '含 FTS5 与空闲页扫描',
    'audit.stat_hits': '隐私风险命中',
    'audit.stat_hits_unit': '要求严格为 0',
    'audit.stat_size': '归档总体积',
    'audit.stat_size_unit': '支持分卷校验',
    'audit.btn_copy_sha': '复制 SHA-256',
    'audit.gate_pass': '通过',
    'audit.gate_fail': '未通过',
    'audit.samples_toggle': '查看脱敏命中样本 ({n})',
    'audit.gate3_policy_strip': '策略：彻底清除私聊',
    'audit.gate3_policy_whitelist': '策略：仅留白名单私聊 ({n})',
    'audit.gate3_policy_keep': '策略：保留全部私聊 ({n})',

    // 7 Audit Gates
    'gate.gate_manifest_checksums.title': '1. 清单结构与 SHA-256 校验',
    'gate.gate_manifest_checksums.desc': '验证 ZIP 无重复条目、manifest 结构完整且所有成员校验和一致。',
    'gate.gate_excluded_paths.title': '2. 禁含路径与敏感文件隔离',
    'gate.gate_excluded_paths.desc': '拦截路径穿越、排除插件、.env / 密钥文件、WAL 日志与插件运行库。',
    'gate.gate_owner_and_private_identity.title': '3. 私聊策略与身份边界核验',
    'gate.gate_owner_and_private_identity.desc': '按当前私聊策略核验未放行的私聊 UMO 与敏感身份是否已彻底清除。',
    'gate.gate_secrets_and_relays.title': '4. API Key、令牌与中转站脱敏',
    'gate.gate_secrets_and_relays.desc': '检测模型密钥、平台令牌、Webhook 凭证、私钥与中转站敏感信息。',
    'gate.gate_sqlite_integrity_and_fts.title': '5. SQLite 完整性与物理擦除',
    'gate.gate_sqlite_integrity_and_fts.desc': '校验 integrity_check、外键、FTS5 影子表与 VACUUM 后底层二进制空闲页。',
    'gate.gate_os_paths_and_denylist.title': '6. 系统用户名路径与自定义黑名单',
    'gate.gate_os_paths_and_denylist.desc': '拦截本机用户目录路径（Users / home）与所有自定义敏感词。',
    'gate.gate_main_db_invariants.title': '7. 主数据库会话链与表结构核验',
    'gate.gate_main_db_invariants.desc': '核验主库敏感表清空状态与对话事件链指针完整性，确保可无损恢复。',

    // Modals: Arm, Unlock, Confirm, Webhook, Login
    'modal.arm_code': 'ARMING SEQUENCE // CONFIRMATION',
    'modal.arm_title': '正式上膛确认窗',
    'modal.arm_lead': '切换为「已上膛 · ARMED」后，若连续未操作超过阈值且确认窗超时无响应，系统将自动把私有仓库转为公开。',
    'modal.arm_confirm_label': '为防误触，请准确输入确认口令：',
    'modal.arm_phrase': '确认启用',
    'modal.arm_cancel': '取消（保持 SAFE）',
    'modal.arm_submit': '确认正式上膛',
    'modal.arm_missing_secret': '未检测到云端 DEADMAN_RELEASE_TOKEN Secret。若电脑长期关机，云端 Actions 无法自动公开仓库。',
    'modal.arm_goto_pat': '去配置云端令牌',
    'modal.arm_local_only': '仅启用本机上膛（已知晓关机时云端不会自动公开）',
    'modal.arm_net_err': '云端连通性异常（非缺失 Secret）：',
    'modal.arm_private_label': '私聊与归档加密状态',
    'modal.arm_private_strip': '私聊已彻底清除',
    'modal.arm_private_whitelist_enc': '白名单私聊 ({n}) · AEAD 加密',
    'modal.arm_private_whitelist_plain': '白名单私聊 ({n}) · 未加密公开',
    'modal.arm_private_keep_enc': '保留全部私聊 · AEAD 加密',
    'modal.arm_private_keep_plain': '保留全部私聊 · 未加密公开',

    'modal.unlock_code': 'POST-TRIGGER LOCK // RECOVERY',
    'modal.unlock_title': '解除触发后只读锁定',
    'modal.unlock_lead': '仅在你已核查公开状态并确认需要重新接管监控时执行解锁。解锁后将自动退回演练模式（SAFE）。',
    'modal.unlock_label': '请输入解除锁定口令：',
    'modal.unlock_phrase': '确认解除锁定',
    'modal.unlock_submit': '确认解除锁定',

    'modal.webhook_title_add': '新增 Webhook 通道',
    'modal.webhook_title_edit': '编辑 Webhook 通道',
    'modal.webhook_contact_add': '新增公开后亲友通知 Webhook',
    'modal.webhook_contact_edit': '编辑公开后亲友通知 Webhook',
    'modal.webhook_provider': '推送平台',
    'modal.webhook_name': '通道名称',
    'modal.webhook_name_placeholder': '例如：我的手机 Bark / 亲友群 Telegram',
    'modal.webhook_url': 'Webhook / API 地址',
    'modal.webhook_secret': '加签密钥 / 令牌（选填）',
    'modal.webhook_chat_id': 'Chat ID（Telegram 必填）',
    'modal.webhook_enabled': '启用该通道',
    'modal.webhook_test': '发送测试消息',
    'modal.webhook_save': '保存通道',

    'modal.login_code': 'HEADLESS ACCESS // AUTHENTICATION',
    'modal.login_title': '控制台访问认证',
    'modal.login_lead': '当前控制台运行在无头远程模式，请输入配置的访问口令以建立安全会话。',
    'modal.login_label': '控制台访问令牌 / 口令',
    'modal.login_placeholder': '输入访问口令…',
    'modal.login_submit': '安全登录',

    // Wizard Modal (Explicit Save + Dirty Guard)
    'wizard.code': 'SETUP WIZARD // 4-STEP INITIALIZATION',
    'wizard.title': 'AstrBot Deadman 快速配置向导',
    'wizard.step1': '1. 数据源与范围',
    'wizard.step2': '2. 私有仓与令牌',
    'wizard.step3': '3. 首包演练与核验',
    'wizard.step4': '4. 弹窗演练与完成',
    'wizard.s1_lead': '选择需要守护的数据目录，系统将以只读方式扫描群聊、私聊与第三方插件（不修改任何原文件）。',
    'wizard.s2_lead': '绑定你的专属 GitHub 私有仓库与窄权限令牌，一键推送心跳、巡检工作流与寄语模板。',
    'wizard.s2_repo_label': 'GitHub 私有仓库（owner/repo）',
    'wizard.s2_new_repo': '新建 GitHub 私有仓',
    'wizard.s2_pat_label': 'Fine-Grained PAT（单仓权限）',
    'wizard.s2_msg_label': '初始封存寄语（可随时修改）',
    'wizard.s2_msg_default': '如果此仓库已转为公开，说明我已超过预设周期未回应。请按 RESTORE-GUIDE.md 恢复这份脱敏归档。',
    'wizard.s2_bootstrap_btn': '一键初始化私有仓库',
    'wizard.s3_lead': '立即生成第一份脱敏快照并运行 7 项零泄露核验，验证归档干净且可上传。',
    'wizard.s3_run_btn': '生成首个快照并运行 7/7 核验',
    'wizard.s4_lead': '演练到期弹窗与提醒通道。向导完成后系统仍默认保持「演练模式（DRILL）」，直到你手动掀盖上膛。',
    'wizard.s4_safe_note': '安全承诺：未在主控台手动掀开红黑安全盖并输入确认口令前，系统绝不会公开你的私有仓库。',
    'wizard.s4_finish': '完成配置并进入主控台',
    'wizard.btn_save_only': '仅保存',
    'wizard.btn_save_next': '保存并继续',
    'wizard.saved_step1': '已保存数据源与隐私范围配置',
    'wizard.unsaved_confirm_title': '向导中有未保存的数据范围更改',
    'wizard.unsaved_confirm_desc': '是否放弃当前修改并关闭向导？如需保留，请先点击「仅保存」。',

    // Architecture Modal
    'arch.code': 'SYSTEM BLUEPRINT // INTERACTIVE',
    'arch.title': '双保险死手开关工作原理图',
    'arch.sc_daily': '1. 日常使用',
    'arch.sc_idle': '2. 开机未操作',
    'arch.sc_offline': '3. 电脑关机兜底',
    'arch.sc_mobile': '4. 手机远程控场',
    'arch.sc_daily_title': '日常使用：无感续命，零打扰',
    'arch.sc_daily_desc': '只要你在电脑上移动键鼠，或在任意聊天软件给 AstrBot 发消息，本地探针会自动刷新心跳并定期同步到私有仓 heartbeat.json，同时按周期上传通过 7/7 核验的脱敏快照。',
    'arch.sc_idle_title': '开机未操作：48h 预警 + 72h 置顶确认窗',
    'arch.sc_idle_desc': '连续未操作达到 48h 时通过 IM / 桌面 / Webhook / 邮件发出预警；到达 72h 时先弹出 5 分钟置顶倒计时确认窗，一键即可取消或延后，超时无响应才会执行公开。',
    'arch.sc_offline_title': '电脑关机兜底：GitHub Actions 独立接管',
    'arch.sc_offline_desc': '即使电脑断电关机，私有仓内的 GitHub Actions 仍按设定周期巡检 heartbeat.json：超过 48h 经云端 Secret 发出离线预警；超过 72h + 宽限期后自动公开仓库并通知亲友。',
    'arch.sc_mobile_title': '手机远程控场：随时重置或暂停',
    'arch.sc_mobile_desc': '外出未带电脑时，打开手机 GitHub App 进入私有仓 Actions → deadman-watch → Run workflow，可随时远程点击 keepalive 重置倒计时，或一键暂停 / 恢复监控。',
    'arch.svg_local': '本机 / 服务器',
    'arch.svg_local_sub': '键鼠 + 对话保活\n7/7 隐私核验 · 5m 确认窗',
    'arch.svg_vault': 'GitHub 私有保险库',
    'arch.svg_vault_sub': 'heartbeat.json · 45天防禁用\nGitHub Actions 定时巡检',
    'arch.svg_mobile': '手机远程控场',
    'arch.svg_mobile_sub': 'GitHub Mobile App 远程重置\n10 平台 Webhook 实时预警',
    'arch.svg_release': '最终公开与通知',
    'arch.svg_release_sub': 'Public Release 自动公开\n亲友联络通知 · 恢复指南',

    // Structured Discovery Warnings (Zero English Leaks!)
    'warn.unknown_plugins_holdback': '发现 {count} 个含存档数据的未知插件，已默认设为安全「仅留插件·不含数据」策略（可在下方插件列表中调整）。',
    'warn.orphan_plugin_data': '检测到 {count} 个已卸载插件的残留数据目录（共 {size}），可使用「排除已卸载残留」一键清理出备份范围。',
    'warn.version_not_detected': '未能自动识别 AstrBot 版本号；如需恢复指南精确锁定版本标签，可在配置文件中指定 astrbot_version_override。',
    'warn.no_owner_ids': '未在管理员列表中检测到除默认占位符外的主人账号 ID（若需主人身份识别，可在活跃保活设置中补充）。',
    'warn.db_inspect_failed': '以只读方式读取主数据库 data_v4.db 失败：{detail}',
    'warn.size_exceeds_split_threshold': '预估源数据体积（{size_mib} MiB）超过单卷上限 {limit_mib} MiB，归档打包时将自动启用分卷输出。',
    'warn.symlink_skipped': '已跳过指向数据目录外部或循环引用的符号链接：{name}',
    'warn.source_dir_missing': '指定的数据目录不存在或无法访问：{path}',
    'warn.private_whitelist_empty': '已选择「仅保留白名单私聊」但白名单为空，当前归档将不保留任何私聊记录。',

    // Toasts & Validation Messages
    'toast.keepalive_ok': '心跳已重置，倒计时已归零',
    'toast.paused_ok': '死手倒计时已暂停',
    'toast.resumed_ok': '死手倒计时已恢复运行',
    'toast.popup_ok': '已触发演练确认窗',
    'toast.notify_ok': '测试提醒已发送',
    'toast.config_saved': '配置已保存并同步',
    'toast.config_reset': '已还原为当前生效配置',
    'toast.msg_saved': '封存寄语已保存',
    'toast.msg_pushed': '寄语已保存并推送至私有仓',
    'toast.token_saved': '访问令牌已加密保存',
    'toast.passphrase_saved': '加密归档口令已安全保存',
    'toast.passphrase_cleared': '已清除加密归档口令',
    'toast.workflow_enabled': '云端巡检工作流已重新启用',
    'toast.armed_ok': '系统已正式上膛（ARMED）',
    'toast.disarmed_ok': '已解除上膛，安全退回演练模式',
    'toast.unlocked_ok': '已解除触发锁定，退回演练模式',
    'toast.tasks_installed': '后台定时任务已安装 / 修复',
    'toast.tasks_uninstalled': '后台定时任务已卸载',
    'toast.bootstrap_ok': '私有仓库初始化成功，心跳与工作流已就绪',
    'toast.discover_ok': '扫描完成，已更新群聊与插件清单',
    'toast.private_discover_ok': '私聊会话扫描完成（共 {n} 个）',
    'toast.copy_ok': '已复制到剪贴板',
    'toast.copy_fail': '复制失败，请手动选中复制',
    'toast.login_ok': '身份验证成功',
    'toast.webhook_test_ok': 'Webhook 测试消息发送成功',
    'toast.webhook_test_fail': 'Webhook 测试失败：{detail}',
    'err.validation_warn_trigger': '提前提醒时间必须大于 0 且严格小于死手触发时间。',
    'err.validation_popup': '确认窗缓冲时长不得低于 0.5 分钟（30 秒）。',
    'err.validation_backup_days': '云端快照更新周期必须为 1–365 之间的整数天。',
    'err.validation_proxy_url': '自定义代理地址须以 http://、https://、socks5:// 或 socks5h:// 开头。',
    'err.empty_token': '请先输入有效的 GitHub Fine-Grained PAT。',
    'err.empty_repo': '请输入格式为 owner/repo 的 GitHub 私有仓库名。',
    'err.empty_passphrase': '请输入至少 8 位的加密口令。',
    'err.empty_webhook_url': '请填写 Webhook 推送地址。',
    'confirm.disarm_title': '确认解除上膛？',
    'confirm.disarm_desc': '解除后系统将退回安全的「演练模式（DRILL）」，超时后不会公开私有仓库。',
    'confirm.uninstall_tasks_title': '确认卸载后台定时任务？',
    'confirm.uninstall_tasks_desc': '卸载后本机将停止自动刷新心跳与周期更新快照，需手动启动守护进程。',
    'confirm.clear_pass_title': '确认清除加密口令？',
    'confirm.clear_pass_desc': '清除后如保持加密模式开启将无法生成加密归档；同时会自动关闭加密开关。',
  },

  en: {
    'meta.title_suffix': 'Deadman Switch Console',
    'common.loading': 'Connecting…',
    'common.refresh': 'Refresh',
    'common.save': 'Save',
    'common.saving': 'Saving…',
    'common.cancel': 'Cancel',
    'common.confirm': 'Confirm',
    'common.close': 'Close',
    'common.copy': 'Copy',
    'common.copied': 'Copied',
    'common.clear': 'Clear',
    'common.add': 'Add',
    'common.edit': 'Edit',
    'common.delete': 'Delete',
    'common.test': 'Test',
    'common.enabled': 'Enabled',
    'common.disabled': 'Off',
    'common.configured': 'Configured',
    'common.not_configured': 'Not Set',
    'common.unknown': 'Unknown',
    'common.none': 'None',
    'common.back': 'Back',
    'common.next': 'Next',
    'common.skip': 'Skip',
    'common.finish': 'Finish',
    'common.online': 'Local Online',
    'common.offline': 'Offline',
    'common.sync_label': 'Sync',
    'common.theme_light': 'Light',
    'common.theme_dark': 'Dark',
    'common.lang_toggle': '中文',
    'common.show_secret': 'Show secret',
    'common.hide_secret': 'Hide secret',
    'common.minutes_per_month': '{mins} min/mo',
    'common.free_quota_note': '(GitHub free tier: 2,000 min/mo)',
    'common.days_unit': 'days',
    'common.hours_unit': 'hrs',
    'common.minutes_unit': 'min',
    'common.items_unit': 'items',
    'common.hits_unit': 'hits',

    // Topbar & Navigation
    'nav.overview': 'Console',
    'nav.rules': 'Rules',
    'nav.seal': 'Seal & Arm',
    'nav.audit': 'Audit',
    'nav.wizard': 'Wizard',
    'nav.arch': 'Architecture',
    'top.mode_drill': 'DRILL MODE',
    'top.mode_armed': 'ARMED · LIVE',
    'top.mode_demo': 'DEMO MODE',
    'top.mode_locked': 'TRIGGER LOCKED',
    'top.mode_paused': 'PAUSED',
    'top.tasks_label': 'Tasks {ok}/{total}',
    'top.tasks_na': 'Tasks --/--',
    'top.pat_ok': 'PAT {days}d',
    'top.pat_warn': 'PAT {days}d left',
    'top.pat_critical': 'PAT Expiring',
    'top.pat_expired': 'PAT Expired',
    'top.pat_title': 'Click to jump to Token settings',
    'top.dirty_title': 'Unsaved changes',
    'top.refresh_title': 'Force refresh local & cloud state',
    'top.theme_title': 'Toggle Dark / Light theme',
    'top.lang_title': 'Switch language (ZH / EN)',

    // Critical Banners
    'banner.workflow_title': 'Cloud Watchdog Workflow Disabled',
    'banner.workflow_inactivity': 'GitHub Actions disabled the scheduled workflow due to repository inactivity. Offline failover is currently inactive.',
    'banner.workflow_manual': 'The deadman-watch cloud workflow is manually disabled. Offline failover is inactive.',
    'banner.workflow_btn': 'Re-enable Workflow',
    'banner.locked_title': 'Post-Trigger Read-Only Lock Active',
    'banner.locked_desc': 'A public release trigger has occurred. Silent resets and re-arming are locked until you explicitly unlock.',
    'banner.locked_btn': 'Unlock',
    'banner.demo_title': 'Safe Demo Mode Active',
    'banner.demo_desc': 'All actions run against an isolated in-memory simulation. Zero disk or GitHub changes will occur.',
    'banner.offline_title': 'Local Console Server Unreachable',
    'banner.offline_desc': 'Cannot reach the local loopback API. Verify the process is running and retry.',
    'banner.offline_btn': 'Reconnect',
    'banner.public_title': 'Target Repository Is Currently PUBLIC',
    'banner.public_desc': 'This repository is publicly visible. Switch it back to Private on GitHub before returning to rehearsal.',
    'banner.paused_title': 'Dead-Man Countdown Paused',
    'banner.paused_desc': 'Warnings and release triggers are suspended until resumed.',
    'banner.paused_btn': 'Resume Timer',
    'banner.snoozed_title': 'Snooze Window Active',
    'banner.snoozed_desc': 'Monitoring is deferred until {until} and will resume automatically.',

    // Tab 1: Overview / Console
    'overview.eyebrow': 'REMAINING BEFORE RELEASE SEQUENCE',
    'overview.wait_connect': 'Waiting for local server…',
    'overview.reading_state': 'Reading local heartbeat and countdown state…',
    'overview.stage_active': 'Monitoring Active · Safe Margin Remaining',
    'overview.stage_warning': 'Warning Threshold Crossed · Confirm Presence',
    'overview.stage_confirm': 'Trigger Reached · Popup / Cloud Grace Active',
    'overview.stage_paused': 'Monitoring Paused · Countdown Frozen',
    'overview.stage_snoozed': 'Snoozed · Release Checks Deferred',
    'overview.stage_locked': 'Triggered · Post-Release Read-Only Lock',
    'overview.next_warn': 'Warn in {time}',
    'overview.next_trigger': 'Trigger in {time}',
    'overview.next_paused': 'Paused',
    'overview.next_locked': 'Locked',
    'overview.clock_sub_tpl': 'Idle {idle} · Last alive {last} ({source})',
    'overview.clock_sub_paused': 'Countdown paused · Last alive {last}',
    'overview.clock_sub_locked': 'Read-only lock active after trigger · Unlock via banner above',
    'overview.liveness_title': 'Liveness Sources',
    'overview.signal_os': 'OS Idle',
    'overview.signal_chat': 'AstrBot Chat',
    'overview.signal_mobile': 'Mobile / Manual',
    'overview.signal_webhook': 'Webhook Keepalive',
    'overview.signal_off': 'Off',
    'overview.signal_idle_s': '{idle} ago',
    'overview.signal_healthy': 'OK',
    'overview.signal_unhealthy': 'Fault',
    'overview.ruler_zero': '0h Reset',
    'overview.ruler_warn': '{h}h Warn',
    'overview.ruler_trigger': '{h}h {p} Popup',
    'overview.ruler_trigger_compact': '{h}h +{p}',
    'overview.ruler_end': 'Release',
    'overview.ruler_note': 'Local heartbeat syncs automatically · Reset remotely anytime via GitHub Mobile App',
    'overview.phase_normal': 'Normal Active Zone',
    'overview.phase_warn': 'Pre-Warning Zone',
    'overview.phase_final': 'Trigger Grace Zone',
    'overview.phase_paused': 'Paused',
    'overview.phase_locked': 'Trigger Locked',
    'overview.btn_keepalive': "I'm Here · Reset Timer",
    'overview.btn_keepalive_sub': 'Refresh local & cloud heartbeat immediately',
    'overview.btn_pause': 'Pause Timer',
    'overview.btn_pause_sub': 'Suspend before travel or maintenance',
    'overview.btn_resume': 'Resume Timer',
    'overview.btn_resume_sub': 'Re-enable timeout watchdog & sync',
    'overview.btn_popup': 'Preview Popup',
    'overview.btn_popup_sub': 'Rehearse the {p} confirmation dialog',

    // Interlock Switch
    'interlock.code': 'ARMING INTERLOCK',
    'interlock.safe_label': 'SAFE · DRILL',
    'interlock.armed_label': 'ARMED · LIVE',
    'interlock.locked_label': 'LOCKED',
    'interlock.cover_aria': 'Flip open protective safety cover',
    'interlock.toggle_aria': 'Toggle armed state',
    'interlock.close_cover': 'Close Cover',
    'interlock.title_safe': 'Drill Mode Active (SAFE)',
    'interlock.desc_safe': 'Rehearsal only — repository will NOT be published on timeout. Flip the cover and toggle switch to arm.',
    'interlock.title_armed': 'Live Switch Armed (ARMED)',
    'interlock.desc_armed': 'Private vault will publish automatically after timeout and unanswered confirmation. Flip cover to disarm anytime.',
    'interlock.title_locked': 'Post-Trigger Lock Active',
    'interlock.desc_locked': 'Interlock is locked after trigger execution. Explicitly unlock via the banner above first.',
    'interlock.toast_open_cover_first': 'Flip open the protective safety cover before toggling the switch.',

    // Archive Snapshot Bay
    'archive.title': 'Archive Snapshot · latest-backup',
    'archive.encrypted_badge': 'AEAD Encrypted',
    'archive.size': 'Archive Size',
    'archive.cycle': 'Sync Cycle',
    'archive.last_backup': 'Last Sync',
    'archive.scope': 'Adapter',
    'archive.scope_astrbot': 'AstrBot · {wl} WL',
    'archive.scope_astrbot_priv': 'AstrBot · {wl} WL · {priv}',
    'archive.scope_folder': 'Folder · {mode}',
    'archive.scope_folder_scan': 'Scan Only',
    'archive.scope_folder_scrub': 'Scrub & Audit',
    'archive.leaks': 'Privacy Audit',
    'archive.sha256': 'SHA-256',
    'archive.btn_sync': 'Sync Snapshot Now',
    'archive.btn_test_notify': 'Send Test Alert',
    'archive.link_repo': 'Private Repo',
    'archive.link_releases': 'Releases',
    'archive.link_actions': 'Remote Reset Actions',
    'archive.audit_pass': 'Audit Passed',
    'archive.audit_fail': 'Audit Failed',
    'archive.audit_none': 'Not Built',
    'archive.leaks_clean': '0 leaks ({passed}/{total})',
    'archive.leaks_hits': '{hits} finding(s)',
    'archive.cycle_fmt': 'Every {days}d',

    // SSE Log Console & 4-Stage Pipeline
    'log.title': 'Snapshot Sync Live Terminal',
    'log.idle': 'Idle',
    'log.running': 'Running',
    'log.done': 'Done',
    'log.failed': 'Failed',
    'log.empty': 'Click "Sync Snapshot Now" to stream live sanitization, 7-gate audit, and upload logs here.',
    'log.stage.scan': '1. Discover',
    'log.stage.pack': '2. Sanitize & Pack',
    'log.stage.audit': '3. 7-Gate Audit',
    'log.stage.upload': '4. Upload',
    'footer.sealed_tag': 'SEALED NOTE',

    // Rules Jump Rail & Sticky Command Save Bar
    'rules.rail.heading': 'Sections',
    'rules.rail.profile': 'Identity',
    'rules.rail.liveness': 'Liveness',
    'rules.rail.timing': 'Timing & Cloud',
    'rules.rail.scope': 'Scope & Plugins',
    'rules.rail.crypto': 'AEAD Crypto',
    'rules.rail.notifications': 'Notifications',
    'rules.rail.proxy': 'GitHub Proxy',
    'rules.rail.tasks': 'Scheduled Tasks',

    'savebar.dirty_count': '{n} section(s) modified',
    'savebar.section.profile': 'Identity',
    'savebar.section.liveness': 'Liveness',
    'savebar.section.timing': 'Timing',
    'savebar.section.scope': 'Scope & Plugins',
    'savebar.section.crypto': 'AEAD',
    'savebar.section.notifications': 'Alerts',
    'savebar.section.proxy': 'Proxy',
    'savebar.shortcut_hint': 'Ctrl+S',

    // Tab 2: Rules & Schedule
    'rules.profile_title': 'Console Identity & Labels',
    'rules.profile_desc': 'Customize the brand and companion title displayed across the console, alerts, and sealed note.',
    'rules.brand_name': 'Console Brand Name',
    'rules.bot_name': 'Bot / Vault Name',

    'rules.liveness_title': 'Liveness Signal Sources',
    'rules.liveness_desc': 'Activity detected by any enabled source refreshes your heartbeat and prevents false triggers.',
    'rules.os_idle_title': 'OS Idle Activity Monitor',
    'rules.os_idle_desc': 'Tracks local keyboard and mouse idle time on desktop workstations.',
    'rules.chat_title': 'AstrBot Owner Chat Auto-Keepalive',
    'rules.chat_desc': 'Simply chatting with your bot from any messaging app automatically proves you are active and resets the timer — no need to touch this computer.',
    'rules.chat_owners_label': 'Extra Owner IDs (optional, comma-separated)',
    'rules.chat_owners_placeholder': 'Leave blank to auto-read admin IDs from AstrBot config',
    'rules.wh_keepalive_title': 'External Webhook Keepalive Endpoint',
    'rules.wh_keepalive_desc': 'Allow external scripts or devices to check in via POST /api/webhooks/keepalive with Bearer token.',

    'rules.timing_title': 'Timing Thresholds & Cloud Schedule',
    'rules.timing_desc': 'Thresholds apply immediately on save and synchronize to cloud heartbeat metadata.',
    'rules.backup_cycle': 'Cloud Snapshot Update Cycle',
    'rules.backup_cycle_help': 'Automatically builds a sanitized snapshot and updates your private GitHub Release on schedule.',
    'rules.backup_note': 'Changes take effect immediately without reinstalling scheduled tasks; missed runs catch up on next boot.',
    'rules.warning_hours': 'Warning Threshold',
    'rules.warning_hours_help': 'Idle hours before pre-warning alerts fire (must be less than Trigger hours).',
    'rules.trigger_hours': 'Trigger Threshold',
    'rules.trigger_hours_help': 'Idle hours before the confirmation popup and release sequence activate.',
    'rules.popup_minutes': 'Confirmation Popup Duration',
    'rules.popup_minutes_help': 'Local topmost dialog countdown (minimum 0.5 min / 30s) with 1-click cancel.',
    'rules.cloud_grace': 'Cloud Offline Grace Period',
    'rules.cloud_grace_help': 'Extra grace minutes GitHub Actions waits past the trigger line when PC is offline.',
    'rules.cloud_interval': 'Cloud Actions Check Interval',
    'rules.cloud_interval_help': 'Shorter intervals react faster when offline while using more free Actions minutes.',
    'rules.watchdog_note': 'Built-in {days}-day anti-inactivity heartbeat guard keeps GitHub Actions enabled automatically.',

    'rules.adapter_title': 'Archive Adapter & Privacy Scope',
    'rules.adapter_desc': 'Choose your archive source, group whitelist, private chat retention policy, and 4-tier plugin rules.',
    'rules.adapter_astrbot': 'AstrBot Bot Data',
    'rules.adapter_folder': 'Generic Folder Archive',
    'rules.astrbot_data_dir': 'AstrBot Data Directory (data_dir)',
    'rules.astrbot_data_placeholder': 'e.g. C:\\Users\\user\\AstrBot\\data or /home/user/AstrBot/data',
    'rules.btn_discover': 'Discover & Scan',
    'rules.discovering': 'Scanning…',
    'rules.detected_candidates': 'Detected candidates:',
    'rules.detected_ver': 'Detected version: {ver} · {groups} groups · {plugins} plugins',
    'rules.whitelist_title': 'Whitelisted Group Chats (keep original IDs; other groups anonymized)',
    'rules.whitelist_empty': 'No whitelisted groups set (all groups will be anonymized)',
    'rules.whitelist_placeholder': 'Enter group ID or name and press Enter',
    'rules.btn_add_group': 'Add Group',
    'rules.plugins_title': '4-Tier Third-Party Plugin Data Policy',
    'rules.plugins_default_label': 'Default for unknown plugins:',
    'rules.plugins_empty': 'Click "Discover & Scan" above to inspect installed plugins and data sizes.',
    'rules.plugin_col_name': 'Plugin',
    'rules.plugin_col_status': 'Data Footprint',
    'rules.plugin_col_policy': 'Policy',
    'rules.plugin_unknown_badge': 'Unknown',
    'rules.plugin_rule_badge': 'Built-in Rule',
    'rules.plugin_rule_configured_badge': 'Rule Set',
    'rules.folder_source_dir': 'Source Directory',
    'rules.folder_source_placeholder': 'e.g. /home/user/vault-files or D:\\ArchiveSource',
    'rules.folder_deadmanignore': 'Respect .deadmanignore rules in source directory',
    'rules.folder_deadmanignore_desc': 'Uses .gitignore syntax to exclude sensitive paths and temp files.',
    'rules.folder_pii_mode': 'Privacy & Secrets Mode',
    'rules.folder_pii_scan': 'Scan & Audit Only (scan_only)',
    'rules.folder_pii_scrub': 'Auto-Scrub & Audit (scrub_and_audit)',
    'rules.folder_excludes': 'Extra Exclude Globs (comma-separated)',
    'rules.folder_excludes_placeholder': '*.log, temp/**, secrets/*',
    'rules.denylist_title': 'Custom Sensitive Denylist (any match aborts archive upload)',
    'rules.denylist_empty': 'No custom denylist terms added',
    'rules.denylist_placeholder': 'Phone numbers, real names, private domains…',
    'rules.btn_add_denylist': 'Add Term',

    // Scope Subtabs & Group Helpers
    'scope.tab_groups': 'Source & Groups',
    'scope.tab_private': 'Private Chats',
    'scope.tab_plugins': 'Plugins',
    'groups.msgs_count': '{n} msgs',
    'groups.convs_count': '{n} chats',
    'groups.inactive_toggle': 'Show disabled platforms / empty legacy sessions ({n})',
    'groups.disabled_platform_badge': 'Disabled Platform',
    'groups.inactive_badge': 'Inactive',
    'groups.no_active_groups': 'No active groups detected yet. Add a group ID or name below.',

    // Private Chat 3-Mode Policy
    'private.title': 'Private Chat & WebChat Retention',
    'private.desc': 'Choose how direct messages and WebChat threads are handled. API keys, admin credentials, and OS paths are always scrubbed.',
    'private.mode.strip_all': 'Strip All Private Chats (Default)',
    'private.mode.strip_all_short': 'Strip All',
    'private.mode.whitelist_only': 'Keep Selected Private Chats',
    'private.mode.whitelist_only_short': 'Selected Only',
    'private.mode.keep_all': 'Keep All Private Chats',
    'private.mode.keep_all_short': 'Keep All',
    'private.aead_on': 'AEAD encryption is ON: retained private chats are published strictly as ciphertext readable only with your passphrase.',
    'private.aead_off': 'Encryption is currently OFF: retained private chats will be readable in plaintext if the repository becomes public (API keys and local paths remain scrubbed).',
    'private.aead_no_pass': 'AEAD encryption is enabled without a saved passphrase. Set a passphrase before building your next snapshot.',
    'private.aead_enable_btn': 'Enable AEAD Encryption',
    'private.aead_set_pass_btn': 'Set Passphrase',
    'private.scan_btn': 'Scan Private Chats',
    'private.scanning': 'Scanning private chats…',
    'private.empty': 'No private chats loaded yet. Click "Scan Private Chats" or add a canonical UMO below.',
    'private.whitelist_empty_hint': 'With an empty whitelist, no private chats are retained. Select sessions below or add one manually.',
    'private.owner_badge': 'Owner DM',
    'private.webchat_badge': 'WebChat',
    'private.webchat_toggle': 'Show WebChat threads ({n})',
    'private.reveal_id': 'Reveal full ID',
    'private.hide_id': 'Mask ID',
    'private.search_placeholder': 'Search DM nickname, platform, or masked ID…',
    'private.add_placeholder': 'Add private UMO (e.g. onebot_qq:FriendMessage:123456)',
    'private.btn_add': 'Add DM',

    // Private Chat Tooltips
    'private.tooltip.strip_all.title': 'Strip All Private Chats (Safest Default)',
    'private.tooltip.strip_all.body': 'Purges all direct messages, WebChat threads, and private plugin memories while preserving group chats and bot persona.',
    'private.tooltip.strip_all.meta': '✓ Groups · ✗ DMs · ✗ WebChat · ✓ Secrets Scrubbed',
    'private.tooltip.whitelist_only.title': 'Keep Selected Private Chats Only',
    'private.tooltip.whitelist_only.body': 'Retains only explicitly whitelisted DMs and their matching plugin memories; all other DMs are strictly purged and audited.',
    'private.tooltip.whitelist_only.meta': '✓ Groups · ✓ Selected DMs · ✗ Other DMs · ✓ Secrets Scrubbed',
    'private.tooltip.keep_all.title': 'Keep All Private Chats',
    'private.tooltip.keep_all.body': 'Preserves all direct messages, WebChat threads, and private memories while still scrubbing API keys, admin auth, and local OS paths.',
    'private.tooltip.keep_all.meta': '✓ Groups · ✓ All DMs · ✓ WebChat · ✓ Secrets Scrubbed',

    // 4-Tier Plugin Policies
    'policy.rule': 'Rule Sanitize',
    'policy.rule_short': 'Rule',
    'policy.holdback': 'Plugin Only',
    'policy.holdback_short': 'Plugin Only',
    'policy.generic_scrub': 'Generic Scrub',
    'policy.generic_scrub_short': 'Scrub',
    'policy.exclude': 'Exclude',
    'policy.exclude_short': 'Exclude',

    // 4-Tier Plugin Policy Tooltips
    'policy.tooltip.rule.title': 'Rule Sanitize (Recommended)',
    'policy.tooltip.rule.body': 'Applies built-in schema-aware rules: keeps plugin code, sanitized config, and policy-compliant data while wiping logs and secrets.',
    'policy.tooltip.rule.meta': '✓ Code · ✓ Sanitized Config · ✓ Rule-Cleaned Data',
    'policy.tooltip.holdback.title': 'Plugin Only · Skip Data (Safest Default)',
    'policy.tooltip.holdback.body': 'Packs plugin code and sanitized config, skipping all plugin_data/ databases and caches. Plugin stays restorable with zero data leak risk.',
    'policy.tooltip.holdback.meta': '✓ Code · ✓ Sanitized Config · ✗ Skip plugin_data',
    'policy.tooltip.generic_scrub.title': 'Keep Data · Generic Scrub',
    'policy.tooltip.generic_scrub.body': 'Packs plugin code, config, and plugin_data/, recursively scrubbing keys, OS paths, denylist terms, and disallowed DMs under the 7-gate audit.',
    'policy.tooltip.generic_scrub.meta': '✓ Code · ✓ Sanitized Config · ✓ Generic-Scrubbed Data',
    'policy.tooltip.exclude.title': 'Exclude Completely',
    'policy.tooltip.exclude.body': 'Omits plugin code, config, and all plugin_data/ files completely, enforced by Audit Gate 2. Ideal for uninstalled leftovers or local-only plugins.',
    'policy.tooltip.exclude.meta': '✗ No Code · ✗ No Config · ✗ No Data',

    'tip.orphan_plugin.title': 'Uninstalled Plugin Leftover',
    'tip.orphan_plugin.body': 'No code or config exists under plugins/; only leftover files remain in plugin_data/. Recommend setting to Exclude.',
    'tip.inactive_group.title': 'Disabled Platform or Empty Legacy Session',
    'tip.inactive_group.body': 'Originates from a disabled adapter or an unnamed 0-message legacy session. Collapsed by default; still scrubbed during build.',
    'tip.default_unknown_policy.title': 'Fallback Policy for Future Unknown Plugins',
    'tip.default_unknown_policy.body': 'Automatically applied to newly installed plugins not explicitly configured below. "Plugin Only" is the safest default.',
    'tip.aead.title': 'AEAD End-to-End Archive Encryption',
    'tip.aead.body': 'Encrypts snapshots using scrypt + AES-256-GCM and bundles standalone_decrypt.py for offline recovery.',

    // Plugin Manager
    'plugins.search_placeholder': 'Search plugin name, description, or ID…',
    'plugins.search_clear': 'Clear search',
    'plugins.preset.recommended': 'Recommended Defaults',
    'plugins.preset.exclude_orphans': 'Exclude Leftovers ({n})',
    'plugins.preset.holdback_unknown': 'Set Unknown → Plugin Only',
    'plugins.preset.applied': 'Preset applied: updated {n} plugin(s)',
    'plugins.preset.noop': 'All plugins already match this preset',
    'plugins.filter.all': 'All',
    'plugins.filter.needs_review': 'Review · Has Data',
    'plugins.filter.builtin': 'Built-in Rules',
    'plugins.filter.no_data': 'No Data',
    'plugins.filter.orphan': 'Leftovers',
    'plugins.filter.excluded': 'Excluded',
    'plugins.batch.select_all': 'Select filtered ({n})',
    'plugins.batch.selected': '{n} selected',
    'plugins.batch.apply_prefix': 'Set to:',
    'plugins.batch.restore_rule': 'Restore Rule',
    'plugins.batch.clear': 'Clear',
    'plugins.batch.applied': 'Updated {n} plugin(s) to "{policy}"',
    'plugins.batch.rule_partial': 'Restored Rule Sanitize for {applied} built-in plugin(s) (skipped {skipped} without rules)',
    'plugins.badge.orphan': 'Leftover',
    'plugins.badge.needs_review': 'Review',
    'plugins.badge.no_data': 'No Data',
    'plugins.badge.builtin': 'Built-in',
    'plugins.badge.excluded': 'Excluded',
    'plugins.data_empty': 'No data (0 B)',
    'plugins.data_files_btn': 'Inspect {n} file(s) · {size}',
    'plugins.data_summary_db': '{n} DB',
    'plugins.data_summary_json': '{n} JSON',
    'plugins.data_summary_media': '{n} Media',
    'plugins.data_summary_other': '{n} Files',
    'plugins.drawer.truncated': '… {n} more file(s) omitted (filenames & sizes only, zero file contents read)',
    'plugins.drawer.no_files': 'No non-empty files under plugin_data/ for this plugin.',
    'plugins.drawer.effect_rule': 'Policy (Rule Sanitize): ✓ Code & config · ✓ Schema-sanitized data below',
    'plugins.drawer.effect_holdback': 'Policy (Plugin Only): ✓ Code & config · ✗ Skipping {size} runtime data below',
    'plugins.drawer.effect_generic_scrub': 'Policy (Generic Scrub): ✓ Code, config & data below after recursive scrub + 7-gate audit',
    'plugins.drawer.effect_exclude': 'Policy (Exclude): ✗ Code, config & {size} runtime data below omitted completely',
    'plugins.no_match': 'No plugins match the current search or filter.',
    'plugins.kind.db': 'DB',
    'plugins.kind.json': 'JSON',
    'plugins.kind.media': 'IMG',
    'plugins.kind.archive': 'ZIP',
    'plugins.kind.other': 'FILE',

    // Encryption Card
    'rules.crypto_title': 'Optional AEAD End-to-End Archive Encryption',
    'rules.crypto_desc': 'OFF by default (publicly readable after release). When ON, archives are AEAD-encrypted so only trusted recipients with your passphrase can decrypt them.',
    'rules.crypto_toggle_title': 'Enable AEAD Archive Encryption',
    'rules.crypto_toggle_desc': 'Encrypts every snapshot and bundles standalone_decrypt.py alongside the archive.',
    'rules.crypto_pass_label': 'Archive Decryption Passphrase',
    'rules.crypto_pass_placeholder': 'Enter a strong passphrase (12+ chars, share offline with trusted contacts)',
    'rules.crypto_save_btn': 'Save Passphrase',
    'rules.crypto_clear_btn': 'Clear Passphrase',
    'rules.crypto_strength_empty': 'Not entered',
    'rules.crypto_strength_weak': 'Weak (use 12+ mixed chars)',
    'rules.crypto_strength_fair': 'Fair',
    'rules.crypto_strength_good': 'Good',
    'rules.crypto_strength_strong': 'Strong',

    // Notifications & Post-Release
    'rules.notify_title': 'Notifications & Post-Release Contacts',
    'rules.notify_desc': 'Configure local alerts, cloud 48h offline pre-warnings, 10-platform webhooks, and post-release trusted contacts.',
    'rules.im_title': 'AstrBot IM Notification',
    'rules.im_desc': 'Send direct messages via local AstrBot OpenAPI to a target UMO.',
    'rules.im_url': 'AstrBot API URL',
    'rules.im_umo': 'Target Session UMO',
    'rules.desktop_title': 'Desktop Toast Notifications',
    'rules.desktop_desc': 'Native OS notification banner (Windows / macOS / Linux).',
    'rules.email_title': 'SMTP Email Notification',
    'rules.email_desc': 'Fallback email channel; SMTP credentials stored securely in OS secret store.',
    'rules.smtp_host': 'SMTP Host',
    'rules.smtp_port': 'Port',
    'rules.smtp_user': 'Username',
    'rules.smtp_from': 'From Address',
    'rules.smtp_to': 'Recipients (comma-separated)',
    'rules.smtp_security': 'Encryption',
    'rules.smtp_sec_ssl': 'SSL / TLS (465)',
    'rules.smtp_sec_starttls': 'STARTTLS (587)',
    'rules.smtp_sec_none': 'Plain',
    'rules.smtp_password': 'SMTP Password / App Token',
    'rules.smtp_password_placeholder': 'Leave blank to keep existing encrypted password',
    'rules.cloud_prewarn_title': 'Cloud 48h Offline Pre-Warning',
    'rules.cloud_prewarn_desc': 'When your computer is powered off, GitHub Actions dispatches a 48h warning using synced cloud secrets.',
    'rules.webhooks_title': '10-Platform Universal Webhooks',
    'rules.webhooks_add': 'Add Webhook',
    'rules.webhooks_empty': 'No webhooks configured (supports Telegram, Discord, Bark, ServerChan, PushPlus, Feishu, DingTalk, WeCom, ntfy, Generic).',
    'rules.contacts_title': 'Post-Release Trusted Contacts',
    'rules.contacts_desc': 'Notified ONLY after the private vault has been publicly released, delivering archive access details.',
    'rules.contacts_add': 'Add Contact Webhook',
    'rules.contacts_empty': 'No post-release contact webhooks configured.',
    'rules.contacts_emails': 'Post-Release Email Addresses (comma-separated)',
    'rules.contacts_emails_placeholder': 'friend@example.com, family@example.com',

    // Proxy Card
    'rules.proxy_title': 'GitHub Network Proxy',
    'rules.proxy_desc': 'Applies only to GitHub API, note pushes, and snapshot uploads; loopback addresses always connect directly.',
    'rules.proxy_system': 'System Proxy',
    'rules.proxy_custom': 'Custom Proxy',
    'rules.proxy_direct': 'Direct',
    'rules.proxy_sys_detect': 'System proxy: {val}',
    'rules.proxy_sys_none': 'System proxy: none detected (direct)',
    'rules.proxy_test_btn': 'Test Connection',
    'rules.proxy_url_label': 'Custom Proxy URL',
    'rules.proxy_url_help': 'Supports http://, https://, socks5://, or socks5h://.',
    'rules.dirty_notice': 'You have unsaved configuration changes',
    'rules.btn_reset': 'Revert Changes',
    'rules.btn_save': 'Save & Sync Cloud',

    // Scheduled Tasks
    'rules.tasks_title': 'Background Scheduled Tasks',
    'rules.tasks_desc_win': 'Manage Windows Task Scheduler silent tasks for heartbeat sync and periodic snapshots.',
    'rules.tasks_desc_linux': 'Manage Linux systemd user timers / background daemon schedules.',
    'rules.tasks_desc_mac': 'Manage macOS launchd background schedules.',
    'rules.tasks_desc_generic': 'Manage background daemon or OS scheduler tasks.',
    'rules.tasks_install': 'Install / Repair Tasks',
    'rules.tasks_uninstall': 'Uninstall Tasks',
    'rules.tasks_empty': 'No background scheduled tasks detected.',
    'task.last_run': 'Last: {time}',
    'task.next_run': 'Next: {time}',
    'task.state.ready': 'Ready',
    'task.state.running': 'Running',
    'task.state.active': 'Active',
    'task.state.disabled': 'Disabled',
    'task.state.missing': 'Missing',
    'task.state.error': 'Error',

    // Tab 3: Seal & Arm
    'seal.msg_title': 'Sealed Message (MESSAGE.md)',
    'seal.msg_desc': 'Written to MESSAGE.md and engraved in the README.md header quote block.',
    'seal.msg_dirty': 'Unsynced',
    'seal.msg_label': 'Message Content',
    'seal.msg_placeholder': 'Write the note or handover guidance shown if this vault is ever published…',
    'seal.msg_chars': '{len} / 4000 chars',
    'seal.btn_save_local': 'Save Locally',
    'seal.btn_save_push': 'Save & Push to Vault',
    'seal.preview_label': 'SEALED NOTE · ENGRAVED LIVE PREVIEW',
    'seal.preview_foot': 'Synced to MESSAGE.md and README.md top quote block',

    'seal.pat_title': 'Fine-Grained GitHub Access Token (PAT)',
    'seal.pat_desc': 'Scoped strictly to one private repository. Stored encrypted locally; input clears immediately after save.',
    'seal.pat_store_ok': 'Local Store: Saved ({src})',
    'seal.pat_store_no': 'Local Store: Not Set',
    'seal.pat_secret_ok': 'Cloud Release Secret: Synced',
    'seal.pat_secret_no': 'Cloud Release Secret: Missing',
    'seal.pat_guide_summary': 'Expand 3-step Fine-Grained PAT setup guide',
    'seal.pat_step1': 'Open GitHub → Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token.',
    'seal.pat_step2': 'Under Repository access choose Only select repositories and pick {repo}.',
    'seal.pat_step3': 'Under Repository permissions grant Administration (Read & write), Contents (Read & write), and Actions (Read & write), then paste below.',
    'seal.pat_placeholder': 'Paste github_pat_... (stored encrypted locally, cleared on submit)',
    'seal.pat_save_btn': 'Encrypt & Save Token',
    'seal.sync_release_secret': 'Sync DEADMAN_RELEASE_TOKEN (required for cloud offline release)',
    'seal.sync_cloud_notify': 'Sync Cloud 48h Pre-Warning Secret (DEADMAN_CLOUD_NOTIFY_JSON)',
    'seal.sync_post_release': 'Sync Post-Release Contacts Secret (DEADMAN_POST_RELEASE_JSON)',

    'seal.checks_title': '4-Item Pre-Arming Readiness Checklist',
    'seal.checks_desc': 'Verify all prerequisites before arming live mode. You can disarm back to Drill mode anytime.',
    'seal.step1_title': '1. Latest Snapshot Zero-Leak Privacy Audit',
    'seal.step1_btn': 'View Audit',
    'seal.step2_title': '2. GitHub Private Vault Online & Locked PRIVATE',
    'seal.step2_btn': 'Check Proxy / Wizard',
    'seal.step3_title': '3. Local Token & Cloud DEADMAN_RELEASE_TOKEN Secret',
    'seal.step3_btn': 'Configure Token',
    'seal.step4_title': '4. Mobile GitHub App Remote Reset Verified',
    'seal.step4_desc': 'When away from your computer, open GitHub Mobile App → Actions → deadman-watch → Run workflow to reset the countdown remotely.',
    'seal.step4_check': 'I have verified remote reset in GitHub Mobile App',
    'seal.step4_btn': 'Open Actions',
    'seal.badge.private': 'PRIVATE',
    'seal.badge.public': 'PUBLIC',
    'seal.badge.unreachable': 'OFFLINE',
    'seal.badge.ready': 'READY',
    'seal.badge.incomplete': 'INCOMPLETE',
    'seal.badge.done': 'OK',
    'seal.badge.todo': 'TODO',
    'seal.badge.synced': 'SYNCED',
    'seal.badge.missing': 'MISSING',
    'seal.badge.pass': 'PASS',
    'seal.badge.pending': 'PENDING',
    'seal.btn_arm': 'Arm Live Switch…',
    'seal.btn_disarm': 'Disarm (Return to Drill)',
    'seal.footer_safe_title': 'Currently in Drill Mode (SAFE)',
    'seal.footer_safe_desc': 'Timeouts will never publish your repository while in Drill mode. Complete checks above to arm.',
    'seal.footer_armed_title': 'Live Switch Armed (ARMED)',
    'seal.footer_armed_desc': 'Unanswered timeouts will publish your private vault. Disarm anytime to pause live enforcement.',

    // Tab 4: Audit
    'audit.wait_title': 'Waiting for Privacy Audit Report…',
    'audit.wait_sub': 'No snapshot audit report found yet. Run "Sync Snapshot Now" from the Console tab.',
    'audit.pass_title': 'All Privacy Audit Gates Passed (Zero Leaks)',
    'audit.pass_sub': 'Every text file, config, and SQLite database was verified with zero sensitive findings.',
    'audit.fail_title': 'Privacy Audit Failed (Upload Blocked)',
    'audit.fail_sub': 'Fail-closed protection triggered: candidate archive was blocked and discarded.',
    'audit.time_label': 'Audited at: {time}',
    'audit.encrypted_yes': 'AEAD Encrypted',
    'audit.encrypted_no': 'Standard ZIP',
    'audit.total_hits_label': 'Total Hits: {hits}',
    'audit.coverage_title': 'Scan Coverage & Integrity Fingerprint',
    'audit.coverage_desc': 'Any gate failure aborts archive creation and blocks cloud upload immediately.',
    'audit.stat_files': 'Files Scanned',
    'audit.stat_files_unit': 'Configs, text & code',
    'audit.stat_sqlite': 'SQLite Databases',
    'audit.stat_sqlite_unit': 'Incl. FTS5 & freelist',
    'audit.stat_hits': 'Leak Findings',
    'audit.stat_hits_unit': 'Must strictly be 0',
    'audit.stat_size': 'Archive Size',
    'audit.stat_size_unit': 'Split-ready checksums',
    'audit.btn_copy_sha': 'Copy SHA-256',
    'audit.gate_pass': 'PASS',
    'audit.gate_fail': 'FAIL',
    'audit.samples_toggle': 'View masked sample(s) ({n})',
    'audit.gate3_policy_strip': 'Policy: Strip All Private',
    'audit.gate3_policy_whitelist': 'Policy: Whitelist Private ({n})',
    'audit.gate3_policy_keep': 'Policy: Keep All Private ({n})',

    // 7 Audit Gates
    'gate.gate_manifest_checksums.title': '1. Manifest Schema & SHA-256 Checksums',
    'gate.gate_manifest_checksums.desc': 'Checks for duplicate ZIP members, valid manifest schema, and matching member SHA-256 digests.',
    'gate.gate_excluded_paths.title': '2. Excluded Paths & Forbidden Files',
    'gate.gate_excluded_paths.desc': 'Blocks path traversal, excluded plugins, .env/keys, WAL sidecars, and runtime plugin DBs.',
    'gate.gate_owner_and_private_identity.title': '3. Private Chat Boundary & Identities',
    'gate.gate_owner_and_private_identity.desc': 'Verifies disallowed private UMOs and identities are purged according to your active private chat policy.',
    'gate.gate_secrets_and_relays.title': '4. API Keys, Tokens & Relay Hosts',
    'gate.gate_secrets_and_relays.desc': 'Verifies zero LLM keys, platform credentials, webhook secrets, PEM keys, or private relay hosts.',
    'gate.gate_sqlite_integrity_and_fts.title': '5. SQLite Integrity & Freelist Wipe',
    'gate.gate_sqlite_integrity_and_fts.desc': 'Runs integrity_check, foreign_key_check, FTS5 shadow inspection, and raw binary freelist scan.',
    'gate.gate_os_paths_and_denylist.title': '6. OS Home Paths & Custom Denylist',
    'gate.gate_os_paths_and_denylist.desc': 'Ensures zero local OS username paths and zero matches against user custom denylist terms.',
    'gate.gate_main_db_invariants.title': '7. Main DB Chain & Table Invariants',
    'gate.gate_main_db_invariants.desc': 'Validates clean sensitive tables and intact conversation event pointers for reliable restore.',

    // Modals
    'modal.arm_code': 'ARMING SEQUENCE // CONFIRMATION',
    'modal.arm_title': 'Confirm Live Arming',
    'modal.arm_lead': 'Once switched to ARMED, exceeding the timeout threshold without response will automatically make your private repository public.',
    'modal.arm_confirm_label': 'To prevent accidental arming, type the confirmation phrase:',
    'modal.arm_phrase': 'CONFIRM ARM',
    'modal.arm_cancel': 'Cancel (Stay SAFE)',
    'modal.arm_submit': 'Confirm Arm Live',
    'modal.arm_missing_secret': 'Cloud secret DEADMAN_RELEASE_TOKEN not detected. Offline GitHub Actions cannot publish if your computer is powered off.',
    'modal.arm_goto_pat': 'Configure Token',
    'modal.arm_local_only': 'Arm local-only (I understand cloud failover will not trigger while powered off)',
    'modal.arm_net_err': 'Remote GitHub check failed (network error, not missing secret):',
    'modal.arm_private_label': 'Private Chat & Archive Encryption',
    'modal.arm_private_strip': 'Private chats stripped',
    'modal.arm_private_whitelist_enc': 'Whitelisted DMs ({n}) · AEAD Encrypted',
    'modal.arm_private_whitelist_plain': 'Whitelisted DMs ({n}) · Plaintext Public',
    'modal.arm_private_keep_enc': 'All Private Chats · AEAD Encrypted',
    'modal.arm_private_keep_plain': 'All Private Chats · Plaintext Public',

    'modal.unlock_code': 'POST-TRIGGER LOCK // RECOVERY',
    'modal.unlock_title': 'Unlock Post-Trigger Lock',
    'modal.unlock_lead': 'Only unlock after reviewing your repository visibility. Unlocking safely resets the switch back to Drill mode (SAFE).',
    'modal.unlock_label': 'Type the unlock confirmation phrase:',
    'modal.unlock_phrase': 'UNLOCK',
    'modal.unlock_submit': 'Confirm Unlock',

    'modal.webhook_title_add': 'Add Webhook Channel',
    'modal.webhook_title_edit': 'Edit Webhook Channel',
    'modal.webhook_contact_add': 'Add Post-Release Contact Webhook',
    'modal.webhook_contact_edit': 'Edit Post-Release Contact Webhook',
    'modal.webhook_provider': 'Provider',
    'modal.webhook_name': 'Display Name',
    'modal.webhook_name_placeholder': 'e.g. My Phone Bark / Trusted Group Telegram',
    'modal.webhook_url': 'Webhook / API URL',
    'modal.webhook_secret': 'Signing Secret / Token (optional)',
    'modal.webhook_chat_id': 'Chat ID (required for Telegram)',
    'modal.webhook_enabled': 'Enable this channel',
    'modal.webhook_test': 'Send Test',
    'modal.webhook_save': 'Save Channel',

    'modal.login_code': 'HEADLESS ACCESS // AUTHENTICATION',
    'modal.login_title': 'Console Authentication',
    'modal.login_lead': 'This console is running in headless auth mode. Enter your configured access token to sign in.',
    'modal.login_label': 'Console Access Token',
    'modal.login_placeholder': 'Enter access token…',
    'modal.login_submit': 'Sign In',

    // Wizard Modal
    'wizard.code': 'SETUP WIZARD // 4-STEP INITIALIZATION',
    'wizard.title': 'AstrBot Deadman Setup Wizard',
    'wizard.step1': '1. Data & Scope',
    'wizard.step2': '2. Private Vault',
    'wizard.step3': '3. First Pack & Audit',
    'wizard.step4': '4. Rehearse & Done',
    'wizard.s1_lead': 'Pick the directory to archive. Discovery runs strictly read-only without modifying source files.',
    'wizard.s2_lead': 'Connect a private GitHub repository and fine-grained PAT to bootstrap heartbeat, cloud watchdog, and note templates.',
    'wizard.s2_repo_label': 'Private GitHub Repository (owner/repo)',
    'wizard.s2_new_repo': 'Create Private Repo',
    'wizard.s2_pat_label': 'Fine-Grained PAT (single-repo scope)',
    'wizard.s2_msg_label': 'Initial Sealed Note (editable anytime)',
    'wizard.s2_msg_default': 'If this repository is now public, I have been unresponsive past the configured threshold. Please follow RESTORE-GUIDE.md to restore this sanitized archive.',
    'wizard.s2_bootstrap_btn': 'One-Click Initialize Private Repo',
    'wizard.s3_lead': 'Build your first sanitized snapshot and verify all 7 zero-leak privacy audit gates.',
    'wizard.s3_run_btn': 'Build Snapshot & Run 7/7 Audit',
    'wizard.s4_lead': 'Test the confirmation popup and alert channels. You will remain safely in DRILL mode until you manually arm.',
    'wizard.s4_safe_note': 'Safety guarantee: your vault stays strictly private in DRILL mode until you flip the safety cover and confirm arming.',
    'wizard.s4_finish': 'Finish & Enter Console',
    'wizard.btn_save_only': 'Save Only',
    'wizard.btn_save_next': 'Save & Continue',
    'wizard.saved_step1': 'Data source & privacy scope saved',
    'wizard.unsaved_confirm_title': 'Unsaved Scope Changes in Wizard',
    'wizard.unsaved_confirm_desc': 'Discard your unsaved scope edits and close the wizard? Click "Save Only" first to keep them.',

    // Architecture Modal
    'arch.code': 'SYSTEM BLUEPRINT // INTERACTIVE',
    'arch.title': 'Dual-Insurance Dead-Man Architecture',
    'arch.sc_daily': '1. Daily Use',
    'arch.sc_idle': '2. PC Idle',
    'arch.sc_offline': '3. PC Powered Off',
    'arch.sc_mobile': '4. Mobile Control',
    'arch.sc_daily_title': 'Daily Use: Silent Liveness Tracking',
    'arch.sc_daily_desc': 'Normal keyboard/mouse activity or chatting with AstrBot automatically refreshes heartbeat.json in your private vault and keeps your 7/7-audited snapshot fresh.',
    'arch.sc_idle_title': 'PC Idle: 48h Warning + 72h Topmost Popup',
    'arch.sc_idle_desc': 'At 48h idle, alerts dispatch across IM, Desktop, Webhooks, and Email. At 72h, a 5-minute topmost confirmation window gives you 1-click cancel or snooze before anything publishes.',
    'arch.sc_offline_title': 'PC Powered Off: Independent Cloud Failover',
    'arch.sc_offline_desc': 'Even when your computer is off, GitHub Actions checks heartbeat.json on schedule: sends a 48h offline pre-warning via cloud secrets, and publishes + notifies trusted contacts after 72h + grace.',
    'arch.sc_mobile_title': 'Mobile Remote Control: Reset or Pause Anywhere',
    'arch.sc_mobile_desc': 'Away without your laptop? Open GitHub Mobile App → Actions → deadman-watch → Run workflow to check in (keepalive), pause, or resume remotely.',
    'arch.svg_local': 'Local / Server',
    'arch.svg_local_sub': 'OS Idle + Chat Liveness\n7/7 Audit · 5m Popup',
    'arch.svg_vault': 'GitHub Private Vault',
    'arch.svg_vault_sub': 'heartbeat.json · 45d Watchdog\nScheduled Actions Check',
    'arch.svg_mobile': 'Mobile Remote Control',
    'arch.svg_mobile_sub': 'GitHub Mobile Remote Reset\nWebhook Alert Channels',
    'arch.svg_release': 'Public Release & Notice',
    'arch.svg_release_sub': 'Public Vault & Release\nTrusted Contacts · Guide',

    // Structured Discovery Warnings
    'warn.unknown_plugins_holdback': '{count} unknown plugin(s) with runtime data defaulted safely to "Plugin Only" (review below if you need their data).',
    'warn.orphan_plugin_data': 'Found {count} uninstalled leftover plugin_data/ folder(s) ({size}); use "Exclude Leftovers" to omit them in 1 click.',
    'warn.version_not_detected': 'Could not auto-detect AstrBot version; set astrbot_version_override if you want RESTORE-GUIDE.md pinned to an exact tag.',
    'warn.no_owner_ids': 'No non-placeholder owner IDs detected in admins_id (configure extra owner IDs under Liveness if needed).',
    'warn.db_inspect_failed': 'Failed to inspect main database data_v4.db read-only: {detail}',
    'warn.size_exceeds_split_threshold': 'Estimated source size ({size_mib} MiB) exceeds single-volume limit {limit_mib} MiB; split archive volumes will be used.',
    'warn.symlink_skipped': 'Skipped symlink outside source root or cyclic directory link: {name}',
    'warn.source_dir_missing': 'Configured source directory does not exist or is unreadable: {path}',
    'warn.private_whitelist_empty': 'Private chat policy is "Selected Only" with an empty whitelist; no private chats will be retained.',

    // Toasts & Messages
    'toast.keepalive_ok': 'Heartbeat refreshed — countdown reset',
    'toast.paused_ok': 'Dead-man countdown paused',
    'toast.resumed_ok': 'Dead-man countdown resumed',
    'toast.popup_ok': 'Rehearsal confirmation popup triggered',
    'toast.notify_ok': 'Test notification dispatched',
    'toast.config_saved': 'Configuration saved and synced',
    'toast.config_reset': 'Reverted to active configuration',
    'toast.msg_saved': 'Sealed message saved locally',
    'toast.msg_pushed': 'Sealed message saved & pushed to private repo',
    'toast.token_saved': 'Access token encrypted and saved',
    'toast.passphrase_saved': 'Archive passphrase securely stored',
    'toast.passphrase_cleared': 'Archive passphrase cleared',
    'toast.workflow_enabled': 'Cloud watchdog workflow re-enabled',
    'toast.armed_ok': 'System armed (LIVE)',
    'toast.disarmed_ok': 'Disarmed — returned safely to Drill mode',
    'toast.unlocked_ok': 'Post-trigger lock cleared — returned to Drill mode',
    'toast.tasks_installed': 'Scheduled tasks installed / repaired',
    'toast.tasks_uninstalled': 'Scheduled tasks uninstalled',
    'toast.bootstrap_ok': 'Private repository initialized with heartbeat & workflow',
    'toast.discover_ok': 'Discovery complete — groups & plugins refreshed',
    'toast.private_discover_ok': 'Private chat scan complete ({n} found)',
    'toast.copy_ok': 'Copied to clipboard',
    'toast.copy_fail': 'Copy failed — please copy manually',
    'toast.login_ok': 'Signed in successfully',
    'toast.webhook_test_ok': 'Webhook test delivered successfully',
    'toast.webhook_test_fail': 'Webhook test failed: {detail}',
    'err.validation_warn_trigger': 'Warning hours must be > 0 and strictly less than Trigger hours.',
    'err.validation_popup': 'Confirmation popup duration must be at least 0.5 minutes (30s).',
    'err.validation_backup_days': 'Backup interval must be an integer between 1 and 365 days.',
    'err.validation_proxy_url': 'Custom proxy URL must start with http://, https://, socks5://, or socks5h://.',
    'err.empty_token': 'Please enter a valid GitHub Fine-Grained PAT first.',
    'err.empty_repo': 'Please enter a repository slug in owner/repo format.',
    'err.empty_passphrase': 'Please enter a passphrase of at least 8 characters.',
    'err.empty_webhook_url': 'Please enter a webhook URL.',
    'confirm.disarm_title': 'Disarm Live Switch?',
    'confirm.disarm_desc': 'Returning to Drill mode (SAFE) prevents automatic publication on timeout.',
    'confirm.uninstall_tasks_title': 'Uninstall Background Tasks?',
    'confirm.uninstall_tasks_desc': 'Automatic heartbeat sync and periodic snapshots will stop until reinstalled or run via daemon.',
    'confirm.clear_pass_title': 'Clear Archive Passphrase?',
    'confirm.clear_pass_desc': 'Clearing the stored passphrase will also disable archive encryption until a new passphrase is saved.',
  },
};

const WEBHOOK_META = {
  telegram: {
    label: { zh: 'Telegram Bot', en: 'Telegram Bot' },
    urlPlaceholder: 'https://api.telegram.org/bot<bot-token>/sendMessage',
    needsChatId: true,
    needsSecret: false,
    hint: { zh: '填入 Bot sendMessage API 地址及目标 Chat ID', en: 'Enter Bot sendMessage URL and target Chat ID' },
  },
  discord: {
    label: { zh: 'Discord Webhook', en: 'Discord Webhook' },
    urlPlaceholder: 'https://discord.com/api/webhooks/<id>/<token>',
    needsChatId: false,
    needsSecret: false,
    hint: { zh: '在频道设置 → 整合 → Webhook 中复制链接', en: 'Copy from Channel Settings → Integrations → Webhooks' },
  },
  bark: {
    label: { zh: 'Bark (iOS)', en: 'Bark (iOS)' },
    urlPlaceholder: 'https://api.day.app/<device-key>/',
    needsChatId: false,
    needsSecret: false,
    hint: { zh: '支持官方或自建 Bark 推送地址，危急事件支持重要警告级别', en: 'Supports official or self-hosted Bark endpoints' },
  },
  serverchan: {
    label: { zh: 'ServerChan 酱', en: 'ServerChan' },
    urlPlaceholder: 'https://sctapi.ftqq.com/<send-key>.send',
    needsChatId: false,
    needsSecret: false,
    hint: { zh: '填入 Server 酱 Turbo 推送接口地址', en: 'Enter ServerChan Turbo push endpoint URL' },
  },
  pushplus: {
    label: { zh: 'PushPlus', en: 'PushPlus' },
    urlPlaceholder: 'https://www.pushplus.plus/send',
    needsChatId: false,
    needsSecret: true,
    hint: { zh: '地址填推送端点，加签密钥栏填入 PushPlus Token', en: 'Use PushPlus endpoint and place your Token in Secret field' },
  },
  feishu: {
    label: { zh: '飞书机器人', en: 'Feishu / Lark' },
    urlPlaceholder: 'https://open.feishu.cn/open-apis/bot/v2/hook/<hook-id>',
    needsChatId: false,
    needsSecret: true,
    hint: { zh: '如机器人开启签名校验，在下方密钥栏填入加签 Secret', en: 'Optional signing secret if bot signature verification is enabled' },
  },
  dingtalk: {
    label: { zh: '钉钉机器人', en: 'DingTalk' },
    urlPlaceholder: 'https://oapi.dingtalk.com/robot/send?access_token=<token>',
    needsChatId: false,
    needsSecret: true,
    hint: { zh: '推荐开启加签安全设置，并在密钥栏填入 SEC... 密钥', en: 'Recommended: enter DingTalk SEC... signing secret' },
  },
  wecom: {
    label: { zh: '企业微信机器人', en: 'WeCom' },
    urlPlaceholder: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=<key>',
    needsChatId: false,
    needsSecret: false,
    hint: { zh: '在企业微信群机器人配置中复制 Webhook 地址', en: 'Copy Webhook URL from WeCom group bot settings' },
  },
  ntfy: {
    label: { zh: 'ntfy.sh / 自建', en: 'ntfy.sh' },
    urlPlaceholder: 'https://ntfy.sh/<your-topic>',
    needsChatId: false,
    needsSecret: true,
    hint: { zh: '如订阅主题受保护，可在密钥栏填写 Bearer 访问令牌', en: 'Optional Bearer token if your ntfy topic requires auth' },
  },
  generic: {
    label: { zh: '通用 JSON', en: 'Generic JSON' },
    urlPlaceholder: 'https://hooks.example.com/deadman',
    needsChatId: false,
    needsSecret: true,
    hint: { zh: 'POST 发送标准 JSON 事件；填密钥时自动附带 X-Deadman-Signature HMAC', en: 'POSTs JSON event; optional HMAC signature in X-Deadman-Signature' },
  },
};

/* ==========================================================================
   Structured Warning Code Map + Raw-String Fallback (Zero English Leaks!)
   ========================================================================== */

const WARNING_CODE_ALIASES = {
  unknown_plugins_holdback: 'warn.unknown_plugins_holdback',
  unknown_plugin_holdback: 'warn.unknown_plugins_holdback',
  unknown_plugins_with_data: 'warn.unknown_plugins_holdback',
  orphan_plugin_data: 'warn.orphan_plugin_data',
  orphan_plugins: 'warn.orphan_plugin_data',
  version_not_detected: 'warn.version_not_detected',
  astrbot_version_unknown: 'warn.version_not_detected',
  version_unknown: 'warn.version_not_detected',
  no_owner_ids: 'warn.no_owner_ids',
  no_owner_ids_discovered: 'warn.no_owner_ids',
  db_inspect_failed: 'warn.db_inspect_failed',
  main_db_inspect_failed: 'warn.db_inspect_failed',
  main_db_read_failed: 'warn.db_inspect_failed',
  size_exceeds_split_threshold: 'warn.size_exceeds_split_threshold',
  size_exceeds_single_volume: 'warn.size_exceeds_split_threshold',
  estimated_size_exceeds_limit: 'warn.size_exceeds_split_threshold',
  size_exceeds_limit: 'warn.size_exceeds_split_threshold',
  symlink_skipped: 'warn.symlink_skipped',
  external_symlink_skipped: 'warn.symlink_skipped',
  blocked_symlink: 'warn.symlink_skipped',
  source_dir_missing: 'warn.source_dir_missing',
  data_dir_missing: 'warn.source_dir_missing',
  data_dir_not_found: 'warn.source_dir_missing',
  private_whitelist_empty: 'warn.private_whitelist_empty',
};

let _currentLang = 'zh';
/** @type {Set<(lang: string) => void>} */
const _langListeners = new Set();

try {
  const saved = window.localStorage.getItem(STORAGE_KEY);
  if (saved === 'en' || saved === 'zh') {
    _currentLang = saved;
  } else if (typeof navigator !== 'undefined' && navigator.language && !navigator.language.toLowerCase().startsWith('zh')) {
    _currentLang = 'en';
  }
} catch (_err) {
  _currentLang = 'zh';
}

function normalizeLang(lang) {
  return String(lang || '').toLowerCase().startsWith('en') ? 'en' : 'zh';
}

export function getLang() {
  return _currentLang;
}

/**
 * Subscribe to language changes.
 * @param {(lang: string) => void} fn
 * @returns {() => void}
 */
export function onLangChange(fn) {
  _langListeners.add(fn);
  return () => _langListeners.delete(fn);
}

export function setLang(lang, persist = true) {
  _currentLang = normalizeLang(lang);
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.lang = _currentLang === 'en' ? 'en' : 'zh-CN';
  }
  if (persist) {
    try {
      window.localStorage.setItem(STORAGE_KEY, _currentLang);
    } catch (_err) {
      // ignore storage errors
    }
  }
  applyDom();
  for (const fn of _langListeners) {
    try {
      fn(_currentLang);
    } catch (err) {
      console.error('[i18n] listener error:', err);
    }
  }
  return _currentLang;
}

/**
 * Translate an i18n key with `{var}` interpolation.
 * @param {string} key
 * @param {Record<string, any>} [vars]
 * @returns {string}
 */
export function t(key, vars) {
  const table = DICT[_currentLang] || DICT.zh;
  let raw = table[key];
  if (raw === undefined) {
    raw = DICT.zh[key] !== undefined ? DICT.zh[key] : key;
  }
  if (!vars || typeof vars !== 'object') return raw;
  return String(raw).replace(/\{(\w+)\}/g, (_m, k) => (vars[k] !== undefined && vars[k] !== null ? String(vars[k]) : ''));
}

/**
 * Translate a backend structured warning (`{ code, params }`) OR raw fallback warning string
 * into crisp localized ZH / EN copy so zero raw English leaks into Chinese UI.
 * @param {string | { code?: string, params?: Record<string, any>, message?: string }} warning
 * @returns {string}
 */
export function translateWarning(warning) {
  if (!warning) return '';

  if (typeof warning === 'object') {
    const code = String(warning.code || '').trim().toLowerCase();
    const params = warning.params && typeof warning.params === 'object' ? { ...warning.params } : {};
    // Normalize common parameter aliases
    if (params.count === undefined && Array.isArray(params.plugins)) {
      params.count = params.plugins.length;
    }
    if (params.detail === undefined && params.error !== undefined) {
      params.detail = params.error;
    }
    if (params.size_mib === undefined && params.estimated_mib !== undefined) {
      params.size_mib = Number.isFinite(Number(params.estimated_mib))
        ? Number(params.estimated_mib).toFixed(1)
        : params.estimated_mib;
    } else if (params.size_mib === undefined && Number.isFinite(Number(params.estimated_bytes))) {
      params.size_mib = (Number(params.estimated_bytes) / (1024 * 1024)).toFixed(1);
    }
    if (params.limit_mib === undefined && params.max_single_mib !== undefined) {
      params.limit_mib = params.max_single_mib;
    }
    const i18nKey = WARNING_CODE_ALIASES[code] || (DICT.zh[`warn.${code}`] ? `warn.${code}` : '');
    if (i18nKey) {
      return t(i18nKey, params);
    }
    if (warning.message) {
      return translateWarning(String(warning.message));
    }
    return code;
  }

  const raw = String(warning).trim();
  if (!raw) return '';

  // Regex fallback for raw CLI/legacy English strings
  let m;
  if (/Unknown plugin\(s\) with plugin_data\//i.test(raw)) {
    const plusMatch = raw.match(/\(\+(\d+)\s+more\)/i);
    const listedPart = raw.split(':')[1] || '';
    const listedCount = listedPart ? listedPart.split('.')[0].split(',').filter((x) => x.trim()).length : 1;
    const totalCount = listedCount + (plusMatch ? Number(plusMatch[1]) : 0);
    return t('warn.unknown_plugins_holdback', { count: Math.max(1, totalCount) });
  }
  if (/AstrBot version could not be detected/i.test(raw)) {
    return t('warn.version_not_detected');
  }
  if (/No owner IDs discovered/i.test(raw)) {
    return t('warn.no_owner_ids');
  }
  if ((m = raw.match(/Failed to inspect data_v4\.db read-only:\s*(.+)$/i))) {
    return t('warn.db_inspect_failed', { detail: m[1].trim() });
  }
  if ((m = raw.match(/Estimated source size \(([\d.]+)\s*MiB\) exceeds ([\d.]+)\s*MiB/i))) {
    return t('warn.size_exceeds_split_threshold', { size_mib: m[1], limit_mib: m[2] });
  }
  if ((m = raw.match(/(?:Skipped|Blocked).*symlink[^:]*:\s*(.+)$/i))) {
    return t('warn.symlink_skipped', { name: m[1].trim() });
  }
  if ((m = raw.match(/(?:data_dir|source_dir).*not (?:exist|found)[^:]*:?\s*(.*)$/i))) {
    return t('warn.source_dir_missing', { path: (m[1] || '').trim() || '--' });
  }
  return raw;
}

/**
 * Localize OS scheduler task state strings (`Ready`, `Running`, `Disabled`, etc.).
 * @param {string} rawState
 * @returns {string}
 */
export function localizeTaskState(rawState) {
  const s = String(rawState || '').trim();
  const low = s.toLowerCase();
  if (low === 'ready') return t('task.state.ready');
  if (low === 'running') return t('task.state.running');
  if (low === 'active') return t('task.state.active');
  if (low === 'disabled') return t('task.state.disabled');
  if (low === 'missing' || low === 'not_installed') return t('task.state.missing');
  if (low.startsWith('error')) return t('task.state.error');
  return s || t('common.unknown');
}

/**
 * Apply declarative `data-i18n*` attributes across a DOM subtree.
 * @param {ParentNode} [root=document]
 */
export function applyDom(root = document) {
  if (!root || typeof root.querySelectorAll !== 'function') return;
  root.querySelectorAll('[data-i18n]').forEach((el) => {
    const key = el.getAttribute('data-i18n');
    if (key) el.textContent = t(key);
  });
  root.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
    const key = el.getAttribute('data-i18n-placeholder');
    if (key) el.setAttribute('placeholder', t(key));
  });
  root.querySelectorAll('[data-i18n-title]').forEach((el) => {
    const key = el.getAttribute('data-i18n-title');
    if (key) {
      el.setAttribute('data-tooltip', t(key));
      el.removeAttribute('title');
    }
  });
  root.querySelectorAll('[data-i18n-aria-label]').forEach((el) => {
    const key = el.getAttribute('data-i18n-aria-label');
    if (key) el.setAttribute('aria-label', t(key));
  });
  root.querySelectorAll('[data-i18n-tooltip-title]').forEach((el) => {
    const key = el.getAttribute('data-i18n-tooltip-title');
    if (key) el.setAttribute('data-tooltip-title', t(key));
  });
  root.querySelectorAll('[data-i18n-tooltip-body]').forEach((el) => {
    const key = el.getAttribute('data-i18n-tooltip-body');
    if (key) el.setAttribute('data-tooltip-body', t(key));
  });
  root.querySelectorAll('[data-i18n-tooltip-meta]').forEach((el) => {
    const key = el.getAttribute('data-i18n-tooltip-meta');
    if (key) el.setAttribute('data-tooltip-meta', t(key));
  });
}

export function getWebhookMeta(provider) {
  return WEBHOOK_META[provider] || WEBHOOK_META.generic;
}

export function listWebhookProviders() {
  return Object.keys(WEBHOOK_META).map((id) => ({
    id,
    label: WEBHOOK_META[id].label[_currentLang] || WEBHOOK_META[id].label.en,
    urlPlaceholder: WEBHOOK_META[id].urlPlaceholder,
    needsChatId: WEBHOOK_META[id].needsChatId,
    needsSecret: WEBHOOK_META[id].needsSecret,
    hint: WEBHOOK_META[id].hint[_currentLang] || WEBHOOK_META[id].hint.en,
  }));
}
