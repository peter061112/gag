import { createContext, createElement, useContext, useMemo, type ReactNode } from 'react';

export type GagLocale = 'zh-CN' | 'en-US';

export type TranslationParams = Readonly<Record<string, string | number>>;

export const ZH_CN_MESSAGES: Readonly<Record<string, string>> = {
  // Core & layout
  'Skip to main conversation': '跳转到主对话区',
  'Loading': '加载中...',
  'Retry': '重试',
  'No data available': '暂无数据',
  'Something went wrong': '加载失败',
  'Close': '关闭',
  'Cancel': '取消',
  'Confirm': '确认',
  'Save': '保存',
  'Delete': '删除',
  'Undo': '撤销',
  'Copy': '复制',
  'Copied': '已复制',
  'Download': '下载',
  'Expand': '展开',
  'Collapse': '收起',
  'Reset all': '重置全部',
  'Clear filters': '清空筛选',
  'Open': '打开',
  'Send': '发送',
  'Stop': '停止',

  // Connection & resilience
  'Network offline': '当前处于离线状态',
  'Reconnecting in {{seconds}}s': '连接已断开，{{seconds}} 秒后重试',
  'Reconnect now': '立即重试',
  'Session expired': '登录状态已过期，请重新登录后继续（已保留当前草稿）',
  'Sign in again': '重新登录',
  'New version available': '检测到新版本，刷新页面即可无损升级',
  'Refresh now': '立即刷新',
  'Access forbidden': '无权访问当前会话',
  'Session not found': '未找到目标会话',

  // Shortcuts
  'Keyboard shortcuts': '快捷键说明',
  'Global search': '全局搜索 / 命令面板',
  'Toggle sidebar': '切换侧边栏',
  'New session': '新建会话',
  'Show shortcuts': '显示快捷键说明',
  'Restore hidden chrome': '恢复隐藏界面壳层',

  // Workbench & containers
  'Agent Workbench': '智能体工作台',
  'Quick Assistant': '快捷助手',
  'Ask anything...': '输入问题或指令...',
  'Open in workbench': '在工作台中打开',
  'Ask with context': '携带上下文提问',
  'Conversation transcript': '对话消息流',
  'Scroll to bottom': '回到底部',
  'New conversation': '新建会话',

  // Sidebar
  'Sessions': '会话列表',
  'Search sessions': '搜索会话或消息内容',
  'Resize sidebar': '调整侧边栏宽度',
  'Collapse sidebar': '折叠侧边栏',
  'Expand sidebar': '展开侧边栏',
  'No sessions yet': '暂无历史会话，点击新建会话开始对话',
  'No matching sessions': '未找到匹配的会话',
  'Pinned': '置顶',
  'Today': '今天',
  'Yesterday': '昨天',
  'Earlier': '更早',
  'Archived': '已归档',
  'Starred only': '仅看星标',
  'Show more ({{count}})': '展开其余 {{count}} 条',
  'Select all filtered': '全选当前筛选结果',
  'Archive': '归档',
  'Restore': '还原',
  'Selected {{count}}': '已选 {{count}} 项',
  'Session archived': '已归档会话',
  'Auto archive': '自动归档策略',
  'Max active sessions': '最多保留活跃会话数',
  'Inactive days threshold': '不活跃天数阈值',
  'Preview dry run': '预览命中结果',
  'Dry run preview: {{count}} sessions will be archived': '试算预览：将归档 {{count}} 条会话',
  'Confirm archive': '确认执行归档',
  'Rename session': '重命名会话',
  'Title cannot be blank': '会话标题不能为空或纯空格',
  'Change category': '手动改标',
  'Delete permanently': '永久删除',
  'Delete confirmation': '确认永久删除',
  'Delete warning {{count}}': '即将永久删除 {{count}} 条会话，该操作不可撤销。',
  'Also revoke public share link': '同时撤销关联的公开分享链接',
  'Share link revoked': '已联动撤销关联分享链接',
  'Sort by recent': '按最近更新',
  'Sort by oldest': '按最早创建',
  'Sort manually': '手动排序',
  'Group by type': '按类型分组',
  'Group by intent': '按意图分组',
  'Group by project': '按项目分组',
  'Pin': '置顶',
  'Unpin': '取消置顶',
  'Star': '星标',
  'Unstar': '取消星标',
  'Move up': '上移',
  'Move down': '下移',

  // Feature rail & panels
  'Feature rail': '功能栏',
  'Fullscreen': '全屏切换',
  'More actions': '更多操作',
  'Tasks': '任务列表',
  'Artifacts': '产物列表',
  'Subagents': '子代理轨迹',
  'Runs': '运行记录',
  'Workspace': '工作区',
  'Branch tree': '分支树',
  'Approvals': '待审批中心',
  'Steps': '执行步骤',
  'Turns': '轮次索引',
  'No pending approvals': '暂无待审批项',
  'Jump to session': '跳转来源会话',
  'Cancel subagent': '取消该子代理',
  'Back to latest': '回到最新',
  'Pending steer': '排队插话',
  'Pending': '待执行',
  'In progress': '执行中',
  'Completed': '已完成',
  'Failed': '已失败',
  'Skipped': '已跳过',
  'Produced this turn': '本轮产出',
  'By category': '按分类桶',
  'By relevance': '按相关性',
  'Platform resources': '平台资源',
  'Artifact files': '产物文件',
  'Docs': '文档',
  'Accessible links': '可访问链接',
  'High relevance': '高相关',
  'Medium relevance': '中相关',
  'Reference': '参考',
  'Evaluating': '评估中',
  'Reachable': '可达',
  'Unreachable': '不可达',
  'Blocked unsafe link': '已拦截不安全链接',
  'Preview truncated at 128KB': '文本超过 128KB，已截断预览，请下载完整文件',
  'Zoom in': '放大',
  'Zoom out': '缩小',
  'Fit screen': '适配窗口',
  'Previous': '上一张',
  'Next': '下一张',
  'Open in new tab': '新标签打开',
  'Switch context draft conflict': '切换上下文检测到未发送草稿',
  'Carry draft and switch': '携带草稿切换',
  'Clear draft and switch': '清空草稿切换',
  'Convert to ticket': '转为工单',

  // Composer & UsageRing
  'Expand composer': '展开输入框',
  'Collapse composer': '收起输入框',
  'Send live steer...': '运行中插话，按 Enter 发送...',
  'Type a message...': '输入消息，Enter 发送，Shift+Enter 换行...',
  'Attach files': '添加附件',
  'Drop files here': '松开以上传附件',
  'Code sync': '代码同步',
  'Voice input': '语音输入',
  'Stop recording': '停止录音',
  'Raw transcript': '原始识别',
  'Corrected transcript': '纠错文本',
  'Polished transcript': '润色文本',
  'Undo voice correction': '撤销纠错回退原转写',
  'Effort': '思考强度',
  'Ultra concurrent': '+ultra 并发探索',
  'Recommended subagents: {{count}}': '建议并发子代理：{{count}}',
  'Skills': '技能包',
  'Search skills': '检索技能包',
  'MCP connections': 'MCP 连接管理',
  'Copy client config': '复制接入配置',
  'Rotate key': '轮换密钥',
  'Revoke key': '吊销密钥',
  'Confirm revoke key': '确认吊销此密钥？吊销后现有客户端将立即失效。',
  'One-time secret notice': '新密钥仅展示一次，请立即妥善保存',
  'Estimating first token': '正在等待首字响应',
  'FAQ and templates': '常见问题与模板目录',
  'Suggested follow-ups': '推荐提问',
  'Slash commands': '斜杠命令',
  'Context usage': '上下文用量',
  'System': '系统提示',
  'Tools': '工具定义',
  'History': '对话历史',
  'Tool outputs': '工具输出',
  'Active turn': '当前轮次',
  'Headroom': '安全余量',
  'Compact threshold': '压缩阈值',
  'Physical window': '物理窗口',
  'Cache hit rate': '缓存命中率',
  'Compactions': '压缩次数',
  'Manual compact': '手动触发压缩',
  'Compact dialog title': '确认压缩上下文',
  'Compact focus placeholder': '可选：输入压缩保留焦点（留空则默认压缩）',
  'Estimated reclaimable': '预估可回收约 {{tokens}} tokens',
  'Compacting...': '压缩执行中...',
  'Reclaimed {{tokens}} tokens': '压缩完成，实际回收 {{tokens}} tokens',
  'Provider cost': '服务端上报费用',
  'Partial history disclaimer': '部分历史轮次未上报用量，统计仅覆盖已记录轮次',
  'Thinking': '思考过程',
  'Thought for {{seconds}}s': '已思考 {{seconds}} 秒',
  'Content exceeds 64KB, showing fast preview': '内容超过 64KB，已切换极速纯文本预览',
  'Show full content': '展开完整内容',

  // Human-in-the-loop cards
  'Clarification required': '需要补充澄清',
  'Recommended': '推荐',
  'Other': '其他',
  'Inline note': '行内备注',
  'Submit answers': '提交答复',
  'Approval required': '需要高危操作审批',
  'Approval expired': '审批已过期',
  'Approve': '批准',
  'Reject': '拒绝',
  'Revoke': '撤销',
  'Approve all': '全部批准',
  'Reject all': '全部拒绝',
  'Additional information': '补充信息（非阻塞）',
  'Template assistant': '参数模板填单',
  'Fill into composer': '填入输入框',
  'Send directly': '直接发送',
  'Required field': '此项为必填项',

  // Dev views (FUN-147)
  'Unified view': '统一视图',
  'Split view': '分栏视图',
  'Auto-switched to unified view due to narrow container': '容器宽度较窄，已自动切换为统一视图',
  'Accept file': '接受文件',
  'Reject file': '拒绝文件',
  'Accept hunk': '接受此块',
  'Reject hunk': '拒绝此块',
  'Accepted': '已接受',
  'Rejected': '已拒绝',
  'Expand {{count}} unchanged lines': '展开 {{count}} 行未变更上下文',
  'Merge conflict detected': '检测到三方合并冲突',
  'Keep ours': '保留当前',
  'Take theirs': '采用传入',
  'Keep both': '保留双方',
  'Binary file diff omitted': '二进制文件已省略差异预览',
  'Filter files...': '过滤工作区文件路径...',
  'Modified': '已修改',
  'Added': '新增',
  'Deleted': '已删除',
  'Untracked': '未跟踪',
  'All streams': '全部',
  'Copy command': '复制命令',
  'Copy output': '复制输出',
  'Output truncated at 64KB': '输出超过 64KB，仅展示尾部 64KB 窗口（已折叠 {{bytes}} 字节）',
  'Download full log': '下载完整日志',
  'Sources': '引用来源',
  'Blocked unsafe path': '已拦截非法路径引用',

  // Collab & DAG (FUN-148)
  'Previous branch': '上一兄弟分支',
  'Next branch': '下一兄弟分支',
  'Edit and fork': '编辑并派生分支',
  'Regenerate branch': '重新生成分支',
  'Switch branch': '切换分支',
  'Fork from here': '从此处派生',
  'Compaction boundary': '压缩替换边界',
  'Branch summary': '分支摘要',
  'Read-only shared snapshot': '只读分享快照',
  'Fork as new session': '基于此快照派生新会话',
  'Share session': '分享会话',
  'Create share link': '创建只读分享链接',
  'Revoke share link': '撤销分享链接',
  'Share revoked': '分享链接已撤销',
  'Copy share link': '复制分享链接',
  'Archived read-only banner': '当前会话已归档，处于只读锁定状态',
  'Restore session': '一键还原会话',
  'Read-only permission notice': '当前为只读权限，禁止编辑与写入操作',
  'Export conversation': '导出会话',
  'Include thinking': '包含思考过程',
  'Include tool steps': '包含工具调用轨迹',
  'Export Markdown': '导出 .md',
  'Export JSON DAG': '导出 .json',
  'Helpful': '有帮助',
  'Unhelpful': '无帮助',
  'Feedback reason': '反馈原因',
  'Optional feedback note': '补充说明（可选）',
  'Submit feedback': '提交反馈',
  'Copy message': '复制原文',
  'Copy link anchor': '复制消息锚点',
  'Running in another tab': '当前会话正在另一标签页运行中',

  // 4-tier deep-link errors
  'conv-missing.title': '会话不存在或已被删除',
  'conv-missing.desc': '无法找到该会话，它可能已被删除或您没有访问记录。',
  'conv-failed.title': '会话加载失败',
  'conv-failed.desc': '加载会话时发生网络或服务端异常，请稍后重试。',
  'share-missing.title': '分享链接已失效',
  'share-missing.desc': '该分享链接不存在、已过期或已被作者撤销。',
  'share-failed.title': '分享快照加载失败',
  'share-failed.desc': '加载分享快照时遇到异常，请重试。',
  'Back to session list': '返回会话列表',
};

export const EN_US_MESSAGES: Readonly<Record<string, string>> = {
  'Skip to main conversation': 'Skip to main conversation',
  'Loading': 'Loading...',
  'Retry': 'Retry',
  'No data available': 'No data available',
  'Something went wrong': 'Something went wrong',
  'Close': 'Close',
  'Cancel': 'Cancel',
  'Confirm': 'Confirm',
  'Save': 'Save',
  'Delete': 'Delete',
  'Undo': 'Undo',
  'Copy': 'Copy',
  'Copied': 'Copied',
  'Download': 'Download',
  'Expand': 'Expand',
  'Collapse': 'Collapse',
  'Reset all': 'Reset all',
  'Clear filters': 'Clear filters',
  'Open': 'Open',
  'Send': 'Send',
  'Stop': 'Stop',
  'Network offline': 'Network offline',
  'Reconnecting in {{seconds}}s': 'Reconnecting in {{seconds}}s',
  'Reconnect now': 'Reconnect now',
  'Session expired': 'Session expired. Sign in again to continue (draft preserved).',
  'Sign in again': 'Sign in again',
  'New version available': 'New version available. Refresh to upgrade cleanly.',
  'Refresh now': 'Refresh now',
  'conv-missing.title': 'Conversation not found',
  'conv-missing.desc': 'This conversation does not exist or has been deleted.',
  'conv-failed.title': 'Failed to load conversation',
  'conv-failed.desc': 'A network or server error occurred while loading this conversation.',
  'share-missing.title': 'Share link unavailable',
  'share-missing.desc': 'This share link does not exist, expired, or was revoked by the author.',
  'share-failed.title': 'Failed to load shared snapshot',
  'share-failed.desc': 'An error occurred while loading the shared snapshot.',
};

function interpolate(template: string, params?: TranslationParams): string {
  if (!params) {
    return template;
  }
  return template.replace(/\{\{(\w+)\}\}/g, (_match, key: string) => {
    const val = params[key];
    return val === undefined ? '' : String(val);
  });
}

export function translate(
  key: string,
  locale: GagLocale = 'zh-CN',
  params?: TranslationParams,
  overrides?: Readonly<Record<string, string>>,
): string {
  const custom = overrides?.[key];
  if (custom !== undefined) {
    return interpolate(custom, params);
  }
  if (locale === 'en-US') {
    const en = EN_US_MESSAGES[key];
    if (en !== undefined) {
      return interpolate(en, params);
    }
    // Fall back to zh-CN per FUN-122 G-08 when en-US translation is missing
    const zhFallback = ZH_CN_MESSAGES[key];
    if (zhFallback !== undefined) {
      return interpolate(zhFallback, params);
    }
    return interpolate(key, params);
  }
  const zh = ZH_CN_MESSAGES[key];
  return interpolate(zh ?? key, params);
}

export interface GagI18nContextValue {
  locale: GagLocale;
  t: (key: string, params?: TranslationParams) => string;
}

const defaultI18nValue: GagI18nContextValue = {
  locale: 'zh-CN',
  t: (key, params) => translate(key, 'zh-CN', params),
};

const GagI18nContext = createContext<GagI18nContextValue>(defaultI18nValue);

export interface GagI18nProviderProps {
  locale?: GagLocale;
  messages?: Readonly<Record<string, string>>;
  children: ReactNode;
}

export function GagI18nProvider({
  locale = 'zh-CN',
  messages,
  children,
}: GagI18nProviderProps) {
  const value = useMemo<GagI18nContextValue>(
    () => ({
      locale,
      t: (key: string, params?: TranslationParams) =>
        translate(key, locale, params, messages),
    }),
    [locale, messages],
  );
  return createElement(GagI18nContext.Provider, { value }, children);
}

export function useGagT(): (key: string, params?: TranslationParams) => string {
  return useContext(GagI18nContext).t;
}

export function useGagLocale(): GagLocale {
  return useContext(GagI18nContext).locale;
}
