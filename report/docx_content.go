package report

// Fixed report prose copied from the penetration-test report template. Dynamic
// values (project name, dates, scope, findings, counts) are assembled in docx.go.

const docxDefaultOrganization = "海尔集团IT平台 基础与安全中心"

const docxSummaryP1 = `本次AI渗透测试是由海尔集团IT领域人力数字化小微授权，由海尔集团IT平台基础与安全中心对授权资产进行的AI渗透测试安全评估。根据本次安全评估结果所提交的AI渗透测试报告，仅用于对测试范围内资产的应用安全现状做出评估和提供安全修复建议。本报告不构成安全隐私合规整体评估建议，请系统负责人遵循《海尔集团信息安全管理策略》等安全规范，参照安全底线、安全基线、数据安全与隐私合规要求等进行整体评估。`

const docxSummaryP2Lead = `本渗透测试报告给出的相关测试结果仅对被评估系统本次测试时的应用安全状态有效，`

const docxSummaryP2Caveat = `当资产发生涉及到的系统构成代码、运行网络、组件、子系统等发生变，或者当AI渗透大模型、AI渗透测试智能体、自动化渗透测试skill等工具升级时本报告不再适用。`

const docxSummaryP2End = `本次渗透测试发现的安全风险汇总如下:`

const docxTestPurpose = `通过本项目的实施，在坚持科学、客观、公正原则的基础上，全面了解被测系统当前的应用安全状况，分析系统所面临的各种应用安全风险，模拟攻击者可能利用的漏洞，根据测试结果发现系统存在的安全问题，并给出安全加固建议。`

var docxTestPurposeBullets = []string{
	"发现授权渗透测试目标系统的安全漏洞",
	"针对发现的漏洞提供加固方案及防护建议",
}

const docxTestBasisLead = `安全测试服务将参考下列规范进行工作。`

var docxTestBasisBullets = []string{
	"信息安全技术 信息安全风险评估方法（GB/T 20984-2022）",
	"OWASP OWASP_Testing_Guide_v4",
	"OWASP OWASP_Top_10",
}

var docxSecurityManagementBullets = []string{
	"遵循《海尔集团信息安全管理策略》等安全规范，参照规范中要求的安全底线、安全基线、数据安全与隐私合规要求等进行自评估；",
	"落实口令管理制度，建议使用独立的、随机生成的满足强度要求的口令，严禁使用弱口令、统一口令，及时销毁临时、测试账户；",
	"加强人员安全意识教育，预防攻击事件发生。例如周期性的修改信息系统口令等；",
	"信息系统上线前增加安全验收环节，保证系统安全上线；",
	"信息系统下线后增加安全退出环境，保证相关信息、防火墙规则、数据的安全处理。",
}

var docxSecurityTechnicalBullets = []string{
	"运行环境部署需要进行加固处理，Web应用访问数据库的用户需要采用最小权限原则，防止攻击者利用数据库缺陷进行权限提升等操作，同时对中间件软件进行降权运行处理，防止脚本木马直接获得系统权限；",
	"关注各个应用系统所使用程序、组件、第三方插件等安全现状，及时更新相应的补丁版本；",
	"加强对敏感服务器、配置文件、目录的访问控制，以免敏感配置信息泄露；",
	"加强信息系统安全配置检查工作。",
}

var docxDevelopmentManagementBullets = []string{
	"在系统开发与运行维护的所有阶段（如：需求、设计、编码、测试、运行和维护）强制实施严格的变更控制，对变更的申请、审核、测试、批准、执行计划与具体实施提出明确要求，确保系统安全性与控制措施不被损害；",
	"针对开发人员对源代码的管理，应严禁将源代码信息上传至Github、外部网盘等，建议建立自运营的代码管理仓库；",
}

const docxAppendixTitle = "附录：漏洞等级状况说明"

type docxAppendixRow struct {
	Label       string
	Description string
	Color       string
}

var docxAppendixRows = []docxAppendixRow{
	{"低危漏洞", "对系统造成较小的影响，攻击成本高，攻击场景较为苛刻，不会直接影响到系统的正常运行，攻击者可能无法通过该漏洞获得权限。", "00B050"},
	{"中危漏洞", "对系统造成一般的影响，攻击成本一般，在特定场景下将可影响系统的正常运行，攻击者需要配合其他安全漏洞方可间接获得权限。", "FFC000"},
	{"高危漏洞", "对系统造成严重的影响，攻击成本低，一般情况下可直接利用而无需特定场景和要求，攻击者可直接利用该漏洞获得权限。", "FF0000"},
}
