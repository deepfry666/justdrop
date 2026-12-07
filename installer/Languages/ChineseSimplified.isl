; JustDrop Simplified Chinese Language Overlay for Inno Setup 6 (MIT License)
; Layered on top of compiler:Default.isl so all standard Inno Setup 6 keys exist.

[LangOptions]
LanguageName=简体中文
LanguageID=$0804
LanguageCodePage=0
DialogFontName=Microsoft YaHei UI
DialogFontSize=9
WelcomeFontName=Microsoft YaHei UI
WelcomeFontSize=12
TitleFontName=Microsoft YaHei UI
TitleFontSize=24
CopyrightFontName=Microsoft YaHei UI
CopyrightFontSize=9

[Messages]
SetupAppTitle=安装程序
SetupWindowTitle=安装 - %1
UninstallAppTitle=卸载
UninstallAppFullTitle=卸载 %1
InformationTitle=信息
ConfirmTitle=确认
ErrorTitle=错误

ButtonBack=< 上一步(&B)
ButtonNext=下一步(&N) >
ButtonInstall=安装(&I)
ButtonOK=确定
ButtonCancel=取消
ButtonYes=是(&Y)
ButtonYesToAll=全部是(&A)
ButtonNo=否(&N)
ButtonNoToAll=全部否(&L)
ButtonFinish=完成(&F)
ButtonBrowse=浏览(&R)...
ButtonWizardBrowse=浏览(&R)...
ButtonNewFolder=新建文件夹(&M)

SelectLanguageTitle=选择安装语言
SelectLanguageLabel=选择安装过程中使用的语言：

ClickNext=单击「下一步」继续，或单击「取消」退出安装程序。
BeveledLabel=JustDrop
BrowseDialogTitle=浏览文件夹
BrowseDialogLabel=在以下列表中选择一个文件夹，然后单击「确定」。
NewFolderName=新建文件夹

WelcomeLabel1=欢迎使用 [name] 安装向导
WelcomeLabel2=本程序将在您的计算机上安装 [name/ver]。%n%n建议您在继续之前关闭所有其他应用程序。

WizardLicense=许可协议
LicenseLabel=在继续之前，请阅读以下重要信息。
LicenseLabel3=请仔细阅读以下许可协议。您必须接受本协议的条款，才能继续安装。
LicenseAccepted=我同意此协议(&A)
LicenseNotAccepted=我不同意此协议(&D)

WizardSelectDir=选择目标位置
SelectDirDesc=您想将 [name] 安装在什么位置？
SelectDirLabel3=安装程序将把 [name] 安装到以下文件夹中。
SelectDirBrowseLabel=若要继续，请单击「下一步」。如果您想选择其他文件夹，请单击「浏览」。
DiskSpaceGBLabel=至少需要 [gb] GB 的可用磁盘空间。
DiskSpaceMBLabel=至少需要 [mb] MB 的可用磁盘空间。

WizardSelectComponents=选择组件
SelectComponentsDesc=应该安装哪些组件？
SelectComponentsLabel2=选择您想安装的组件；取消选中您不想安装的组件。准备好继续后，请单击「下一步」。
FullInstallation=完整安装
CompactInstallation=精简安装
CustomInstallation=自定义安装
NoUninstallWarningTitle=组件已存在
NoUninstallWarning=安装程序检测到以下组件已经安装在您的计算机上：%n%n%1%n%n取消选择这些组件不会卸载它们。%n%n您仍要继续吗？
ComponentSize1=%1 KB
ComponentSize2=%1 MB
ComponentsDiskSpaceGBLabel=当前选择至少需要 [gb] GB 的可用磁盘空间。
ComponentsDiskSpaceMBLabel=当前选择至少需要 [mb] MB 的可用磁盘空间。

WizardSelectTasks=选择附加任务
SelectTasksDesc=您想要执行哪些附加任务？
SelectTasksLabel2=选择在安装 [name] 时希望安装程序执行的附加任务，然后单击「下一步」。

WizardReady=准备安装
ReadyLabel1=安装程序现已准备就绪，可以在您的计算机上安装 [name]。
ReadyLabel2a=单击「安装」继续此安装；如果您想查看或更改任何设置，请单击「上一步」。
ReadyLabel2b=单击「安装」继续此安装。
ReadyMemoUserInfo=用户信息：
ReadyMemoDir=目标位置：
ReadyMemoType=安装类型：
ReadyMemoComponents=选定组件：
ReadyMemoGroup=开始菜单文件夹：
ReadyMemoTasks=附加任务：

WizardPreparing=正在准备安装
PreparingDesc=安装程序正在准备在您的计算机上安装 [name]。
ApplicationsFound=以下应用程序正在使用安装程序需要更新的文件。建议允许安装程序自动关闭这些应用程序。
ApplicationsFound2=以下应用程序正在使用安装程序需要更新的文件。建议允许安装程序自动关闭这些应用程序。安装完成后，安装程序将尝试重新启动这些应用程序。
CloseApplications=自动关闭应用程序(&A)
DontCloseApplications=不要关闭应用程序(&D)
ErrorCloseApplications=安装程序无法自动关闭所有应用程序。建议您在继续之前手动关闭所有正在使用待更新文件的应用程序。
StatusClosingApplications=正在关闭应用程序...
StatusRestartingApplications=正在重新启动应用程序...
WizardInstalling=正在安装
InstallingLabel=安装程序正在您的计算机上安装 [name]，请稍候。
StatusExtractFiles=正在解压文件...
StatusCreateIcons=正在创建快捷方式...
StatusCreateIniEntries=正在创建配置项...
StatusCreateRegistryEntries=正在创建注册表项...
StatusRegisterFiles=正在注册文件...
StatusSavingUninstall=正在保存卸载信息...
StatusRunProgram=正在完成安装...
StatusRollback=正在回滚更改...

FinishedHeadingLabel=正在完成 [name] 安装向导
FinishedLabelNoIcons=安装程序已在您的计算机上完成 [name] 的安装。
FinishedLabel=安装程序已在您的计算机上完成 [name] 的安装。您可以通过选择已安装的快捷方式来运行该应用程序。
ClickFinish=单击「完成」退出安装程序。

ConfirmUninstall=您确定要完全移除 %1 及其所有组件吗？
UninstallOnlyOnWin64=此安装只能在 64 位 Windows 上卸载。
OnlyAdminCanUninstall=此安装只能由具有管理员权限的用户卸载。
UninstallStatusLabel=正在从您的计算机中移除 %1，请稍候。
UninstalledAll=已成功从您的计算机中移除 %1。
UninstalledMost=已完成 %1 的卸载。%n%n部分元素未能移除，您可以手动删除它们。
UninstalledAndNeedsRestart=要完成 %1 的卸载，必须重新启动您的计算机。%n%n您现在要重新启动吗？
UninstallDataCorrupted=「%1」文件已损坏，无法卸载。
UninstallNotFound=文件「%1」不存在，无法卸载。
UninstallOpenError=无法打开文件「%1」，无法卸载。
UninstallUnsupportedVer=此版本的卸载程序无法识别卸载日志文件「%1」的格式，无法卸载。
UninstallUnknownEntry=卸载日志中遇到未知条目（%1）。
UninstallAppRunningError=卸载程序检测到 %1 正在运行。%n%n请先关闭它的所有实例，然后单击「确定」继续，或单击「取消」退出。
SetupFileMissing=安装目录中缺少文件 %1。请修正问题或重新获取本程序的副本。
SetupFileCorrupt=安装文件已损坏，请重新获取本程序的副本。
SetupFileCorruptOrWrongVer=安装文件已损坏，或与此版本的安装程序不兼容。请修正问题或重新获取本程序的副本。
SetupAborted=安装尚未完成。%n%n请修正问题后重新运行安装程序。
WindowsVersionNotSupported=本程序不支持您计算机上运行的 Windows 版本。
OnlyOnTheseArchitectures=本程序只能安装在专为以下处理器架构设计的 Windows 版本上：%n%n%1
AdminPrivilegesRequired=安装本程序时您必须以管理员身份登录。
ErrorCreatingDir=安装程序无法创建目录「%1」
ErrorCreatingTemp=尝试在目标目录中创建文件时出错：
ErrorReplacingExistingFile=尝试替换现有文件时出错：
ErrorRestartReplace=RestartReplace 失败：
ErrorRegOpenKey=打开注册表项时出错：%n%1\%2
ErrorRegCreateKey=创建注册表项时出错：%n%1\%2
ErrorRegWriteKey=写入注册表项时出错：%n%1\%2

ExitSetupTitle=退出安装程序
ExitSetupMessage=安装尚未完成。如果现在退出，将不会安装该程序。%n%n您可以稍后再次运行安装程序以完成安装。%n%n确定要退出安装程序吗？

[CustomMessages]
AdditionalIcons=附加选项：
UninstallProgram=卸载 %1
