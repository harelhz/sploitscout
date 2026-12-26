//! Recognises web software, and above all its exact version, from what a page gives away:
//! headers, cookies, the generator tag, the title, the page source, and for products that hide
//! their version there, one or two extra pages that do not.

use super::http::{Response, unescape};
use crate::model::Software;
use crate::net::printable;
use At::*;
use regex::Regex;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq)]
enum At {
    /// A header line, with its name in lower case: "x-powered-by: PHP/5.6".
    Header,
    /// The name of a cookie.
    Cookie,
    /// `<meta name="generator">`.
    Generator,
    Title,
    /// The page source. Text here must belong to the product alone: sites write about others too.
    Body,
    /// The page source, for the version of a product that a rule further up found on this page.
    Detail,
    /// An extra page, relative to the product's folder, asked only when the version is still unknown.
    Page(&'static str),
}

/// Product, where to look, what to look for. Group 1, if there is one, is the version.
///
/// Products are named the way exploit titles name them. "Name/8" fixes the version to 8.
const RULES: &[(&str, At, &str)] = &[
    // Languages, frameworks and application servers
    ("PHP", Header, r"^x-powered-by: PHP/(\S+)"),
    ("PHP", Body, r#"<h1 class="p">PHP Version ([^<\s]+)"#),
    ("PHP", Cookie, r"^PHPSESSID$"),
    ("ASP.NET", Header, r"^x-aspnet-version: (\S+)"),
    ("ASP.NET", Header, r"^x-powered-by: ASP\.NET"),
    ("ASP.NET", Cookie, r"^ASP\.NET_SessionId$"),
    ("ASP.NET", Body, r"ASP\.NET Version:\s*([\d.]+)"),
    ("Apache httpd", Body, r"<address>Apache/(\d[\w.-]*)"),
    ("Apache Tomcat", Title, r"^Apache Tomcat(?:/(\d[\w.-]*))?"),
    ("Apache Tomcat", Body, r"<h3>Apache Tomcat/(\d[\w.-]*)"),
    ("Apache Tomcat", Header, r#"^(?:server: Apache[- ]Coyote|www-authenticate: .*"Tomcat )"#),
    ("Apache Tomcat", Page("docs/RELEASE-NOTES.txt"), r"Apache Tomcat Version (\d[\w.-]*)"),
    ("Jetty", Body, r"Powered by Jetty://\s*(\d[\w.-]*)"),
    ("JBoss", Header, r"^x-powered-by: .*JBoss(?:AS)?-(\d[\d.]*)"),
    ("JBoss", Title, r"^(?:Welcome to )?JBoss(?: AS| Application Server| EAP)?(?: (\d[\d.]*))?"),
    ("WildFly", Title, r"^Welcome to WildFly(?: Application Server)?(?: (\d[\d.]*))?"),
    ("GlassFish", Header, r"^(?:server|x-powered-by): .*GlassFish.*? v?(\d[\d.]*)"),
    ("GlassFish", Title, r"^GlassFish Server"),
    ("Oracle WebLogic Server", Body, r"WebLogic Server(?: -)? Version:\s*([\d.]+)"),
    ("Oracle WebLogic Server", Body, r"From RFC 2068 <i>Hypertext Transfer Protocol"),
    ("Oracle WebLogic Server", Cookie, r"^ADMINCONSOLESESSION$"),
    (
        "Oracle WebLogic Server",
        Page("console/login/LoginForm.jsp"),
        r"WebLogic Server(?: -)? Version:\s*([\d.]+)",
    ),
    ("Adobe ColdFusion/8", Body, r"Copyright \(c\) 1995-2006 Adobe"),
    (
        "Adobe ColdFusion/9",
        Body,
        r"Copyright \(c\) (?:1995-2009|1997-2012) Adobe Systems, Inc\. All rights reserved",
    ),
    ("Adobe ColdFusion", Title, r"^ColdFusion Administrator"),
    ("Adobe ColdFusion", Cookie, r"^CF(?:ID|TOKEN|GLOBALS)$"),
    ("Werkzeug", Title, r"Werkzeug Debugger"),
    ("Express", Header, r"^x-powered-by: Express$"),
    ("Express", Cookie, r"^connect\.sid$"),
    ("Xdebug", Header, r"^xdebug: v?(\d[\w.-]*)"),
    ("Next.js", Header, r"^x-powered-by: Next\.js(?: (\d\S*))?"),
    ("Next.js", Body, r#"<script id="__NEXT_DATA__"|/_next/static/"#),
    ("Ruby on Rails", Body, r#"<meta name="csrf-param" content="authenticity_token""#),
    ("Django", Body, r"<th>Django Version:</th>\s*<td>([\d.]+)"),
    ("Django", Body, r#"name=["']csrfmiddlewaretoken["']|<code>DEBUG = True</code>"#),
    ("Laravel", Cookie, r"^laravel_session$"),
    ("Laravel", Header, r"^set-cookie: [\w-]+=eyJpdiI6"),
    ("Symfony", Header, r"^x-debug-token: "),
    ("CodeIgniter", Cookie, r"^ci_session$"),
    ("CakePHP", Cookie, r"^CAKEPHP$"),
    ("ThinkPHP", Header, r"^x-powered-by: ThinkPHP"),
    ("ThinkPHP", Body, r"ThinkPHP(?:</a>\s*<\w+>| )V(\d[\d.]*)<"),
    ("Spring Boot", Body, r#"Whitelabel Error Page|^\{"timestamp":[^{}]+"status":\d+,"error":""#),
    ("Apache Struts", Title, r"^Struts2? (?:Showcase|Problem Report)"),
    ("Apache Struts", Body, r#"(?:href|action)=["'][^"'?]*\.action\b"#),
    ("Apache Shiro", Header, r"^set-cookie: rememberMe=deleteMe"),
    ("PrimeFaces", Body, r#"primefaces[^"']*?[?&;]v=(\d[\d.]+)"#),
    ("Telerik UI", Body, r"Telerik\.Web\.UI(?:,|%2[cC])(?:\s|\+|%20)*Version(?:=|%3[dD])([\d.]+)"),
    ("Passenger", Header, r"^(?:server|x-powered-by): .*Phusion[ _]Passenger[^\d]{0,4}(\d[\d.]*)?"),
    ("Varnish", Header, r"^via: .*varnish(?:.*Varnish/([\d.]+))?"),
    ("Squid", Header, r"^(?:via|x-cache|x-cache-lookup|server): .*squid/?(\d[\w.]*)?"),
    ("Squid", Body, r"\(squid/(\d[\w.]*)\)"),
    ("HAProxy", Title, r"^Statistics Report for HAProxy"),
    ("HAProxy", Detail, r"HAProxy version (\d[\w.-]*)"),
    // Content management systems, blogs, shops, forums and wikis
    ("WordPress", Generator, r"^WordPress (\d[\w.-]*)"),
    ("WordPress", Body, r"/wp-(?:content|includes)/|https://api\.w\.org/"),
    ("WordPress", Header, r"^link: .*https://api\.w\.org/"),
    ("WordPress Plugin W3 Total Cache", Header, r"^x-powered-by: W3 Total Cache/(\d[\d.]*)"),
    ("Drupal", Body, r"/core/misc/drupal\.js\?v=(\d+\.\d+\.\d+)"),
    ("Drupal", Generator, r"^Drupal (\d[\d.]*)"),
    ("Drupal", Header, r"^x-generator: Drupal (\d[\d.]*)"),
    ("Drupal", Header, r"^x-drupal-"),
    ("Drupal", Body, r"Drupal\.settings|data-drupal-|/sites/(?:default|all)/(?:files|themes|modules)/"),
    ("Drupal", Page("CHANGELOG.txt"), r"^\s*Drupal (\d+\.\d+(?:\.\d+)?),"),
    ("Drupal", Page("core/install.php"), r#"site-version">\s*(\d[\d.]+)"#),
    ("Joomla", Generator, r"^Joomla!?(?: (\d[\d.]*))?"),
    ("Joomla", Body, r"/media/(?:jui|system)/js/|option=com_\w+|/components/com_|If the Joomla site"),
    ("Joomla", Page("administrator/manifests/files/joomla.xml"), r"<version>(\d[\w.-]*)</version>"),
    ("Joomla", Page("language/en-GB/en-GB.xml"), r"<version>(\d[\w.-]*)</version>"),
    ("Magento", Body, r"Mage\.Cookies|/skin/frontend/|text/x-magento-init"),
    ("Magento", Page("magento_version"), r"^Magento/(\d[\d.]*)"),
    ("Magento", Page("downloader/"), r"Magento Connect Manager ver\. (\d[\d.]*)"),
    ("PrestaShop", Generator, r"^PrestaShop"),
    ("PrestaShop", Cookie, r"^PrestaShop-"),
    ("OpenCart", Cookie, r"^OCSESSID$"),
    ("osCommerce", Cookie, r"^osCsid$"),
    ("osCommerce", Body, r"osCommerce Online Merchant v(\d[\d.]*)"),
    ("Nibbleblog", Body, r"(?i)powered by nibbleblog|/nibbleblog/|nibbleblog\.com"),
    ("Nibbleblog", Page("README"), r"(?i)version:\s*v?(\d[\d.]*)"),
    ("CMS Made Simple", Body, r"CMS Made Simple</a> version (\d[\d.]*)"),
    ("CMS Made Simple", Generator, r"^CMS Made Simple"),
    ("CMS Made Simple", Cookie, r"^CMSSESSID"),
    ("CMS Made Simple", Page("doc/CHANGELOG.txt"), r"(?m)^Version (\d[\d.]*)"),
    ("Concrete5", Generator, r"^(?i:concrete ?(?:5|cms))(?: -)?(?: (\d[\d.]*))?"),
    ("TYPO3", Generator, r"^TYPO3(?: CMS)?(?: (\d[\d.]*))?"),
    ("TYPO3", Body, r"/typo3(?:conf|temp)/"),
    ("TYPO3", Cookie, r"^[bf]e_typo_user$"),
    ("Umbraco CMS", Body, r"(?i)umbraco\.sys\.servervariables|/umbraco/(?:lib|assets|js)/|/umbraco_client/"),
    ("DotNetNuke", Generator, r"^DotNetNuke"),
    ("DotNetNuke", Cookie, r"(?i)^\.?dotnetnuke|^dnn_IsMobile$"),
    ("Sitecore", Cookie, r"^SC_ANALYTICS_GLOBAL_COOKIE$"),
    ("Ghost CMS", Generator, r"^Ghost (\d[\d.]*)"),
    ("October CMS", Cookie, r"^october_session$"),
    ("October CMS", Body, r"/modules/(?:system|backend)/assets/"),
    ("Bludit", Body, r#"/bl-(?:kernel|themes|plugins)/[^"']*\?version=(\d[\d.]*)"#),
    ("Bludit", Generator, r"^Bludit"),
    ("Bludit", Cookie, r"^BLUDIT-KEY$"),
    ("GetSimple CMS", Body, r"jquery\.getsimple\.js\?v=(\d[\d.]*)|GetSimple CMS.{0,99}Version\s*(\d[\d.]*)"),
    ("GetSimple CMS", Generator, r"^GetSimple"),
    (
        "GetSimple CMS",
        Page("admin/"),
        r"jquery\.getsimple\.js\?v=(\d[\d.]*)|GetSimple CMS.{0,99}Version\s*(\d[\d.]*)",
    ),
    ("Subrion CMS", Body, r"Subrion\s+CMS(?:</a>)?\s+v(\d[\d.]*)"),
    ("Subrion CMS", Generator, r"^Subrion"),
    ("Subrion CMS", Cookie, r"^INTELLI_"),
    ("Subrion CMS", Page("panel/"), r"Subrion\s+CMS(?:</a>)?\s+v(\d[\d.]*)"),
    ("Textpattern", Generator, r"^Textpattern"),
    ("Textpattern", Page("README.txt"), r"Textpattern CMS (\d[\d.]*)"),
    ("Pluck CMS", Generator, r"^pluck(?: (\d[\d.]*))?"),
    ("Pluck CMS", Page("login.php"), r"pluck (\d[\d.]*)"),
    ("Backdrop CMS", Generator, r"^Backdrop CMS(?: (\d[\d.]*))?"),
    ("FUEL CMS", Body, r"(?is)welcome to fuel cms.{0,400}?version (\d[\d.]*)"),
    ("CuteNews", Body, r"(?i)cutephp\.com[^>]*>\s*CuteNews(?:\s+(?:v\.?)?(\d[\d.]*))?"),
    ("CuteNews", Title, r"Powered by CuteNews"),
    ("SweetRice", Body, r"(?i)powered by <a[^>]*>\s*(?:Basic-CMS|SweetRice)|\bSweetRice\b"),
    ("SweetRice", Page("inc/latest.txt"), r"^(\d[\d.]*)"),
    ("Monstra CMS", Generator, r"Monstra (\d[\d.]*)"),
    ("Navigate CMS", Body, r"Navigate CMS v(\d[\d.]*)"),
    ("Bolt CMS", Generator, r"^Bolt$"),
    ("Koken", Generator, r"^Koken (\d[\d.]*)"),
    ("Cuppa CMS", Title, r"^Cuppa CMS"),
    ("WonderCMS", Body, r"(?i)powered by <a[^>]*wondercms\.com"),
    ("Wolf CMS", Body, r"Wolf CMS</a>"),
    ("CMSimple", Generator, r"^CMSimple(?:_XH)? (\d[\d.]*)"),
    ("Gila CMS", Generator, r"^Gila CMS"),
    ("Grav CMS", Generator, r"^GravCMS"),
    ("Craft CMS", Header, r"^x-powered-by: .*Craft CMS"),
    ("Craft CMS", Cookie, r"^CraftSessionId$"),
    ("Strapi", Header, r"^x-powered-by: Strapi"),
    ("Strapi", Page("admin/init"), r#""strapiVersion":"([^"]+)"#),
    ("SPIP", Generator, r"^SPIP (\d[\d.]*)"),
    ("SPIP", Header, r"^composed-by: SPIP (\d[\d.]*)"),
    ("Liferay Portal", Header, r"^liferay-portal: .*?(\d+\.\d[\d.]*)"),
    ("Movable Type", Generator, r"^Movable Type(?: \w+)? (\d[\d.]*)"),
    ("Serendipity", Generator, r"^Serendipity v\.(\d[\d.]*)"),
    ("Moodle", Cookie, r"^MoodleSession"),
    ("Moodle", Body, r#""moodle":\{"name":"moodle"|content="moodle[,"]"#),
    ("Moodle", Page("lib/upgrade.txt"), r"=== (\d[\d.]*)"),
    ("Chamilo LMS", Generator, r"^Chamilo(?: (\d[\d.]*))?"),
    ("phpBB", Cookie, r"^phpbb\d?_"),
    ("phpBB", Body, r"Powered by (?:<a[^>]*>)?phpBB(?:</a>)?(?: (\d[\d.]+))?"),
    ("vBulletin", Generator, r"^vBulletin (\d[\d.]*)"),
    ("MyBB", Cookie, r"^mybb\["),
    ("MyBB", Body, r"(?i)powered by <a[^>]*>MyBB(?: (\d[\d.]*))?"),
    ("e107", Body, r"/?e107_(?:plugins|themes|images|files)/"),
    ("MediaWiki", Generator, r"^MediaWiki (\d[\w.-]*)"),
    ("DokuWiki", Generator, r"^DokuWiki(?: Release (\S+))?"),
    ("DokuWiki", Cookie, r"^DokuWiki$"),
    ("TWiki", Body, r"/twiki/(?:bin|pub)/|TWiki\.org"),
    ("TikiWiki", Body, r"TikiWiki v(\d[\d.]*)|tiki-index\.php"),
    ("XWiki", Body, r"data-xwiki-reference|/xwiki/(?:bin|resources|skins)/"),
    ("XWiki", Detail, r"XWiki(?: [A-Z][\w-]+)* (\d+\.\d+(?:\.\d+)?)"),
    ("Zenphoto", Body, r"<!-- zenphoto version (\d[\d.]*)"),
    ("Coppermine Photo Gallery", Body, r"<!--\s*Coppermine Photo Gallery (\d[\d.]*)"),
    // Mail, files and office
    ("Roundcube", Body, r#""rcversion":(\d+)"#),
    ("Roundcube", Cookie, r"^roundcube_sess"),
    ("Roundcube", Title, r"^Roundcube Webmail"),
    ("SquirrelMail", Body, r"SquirrelMail [Vv]ersion (\d[\w.]*)"),
    ("SquirrelMail", Cookie, r"^SQMSESSID$"),
    ("RainLoop", Body, r"rainloop/v/(\d[\d.]*)/"),
    ("Horde", Cookie, r"^Horde$"),
    ("Zimbra", Title, r"^Zimbra"),
    ("Zimbra", Cookie, r"^ZM_TEST$"),
    ("Microsoft Exchange Server", Header, r"^x-owa-version: (\d[\d.]*)"),
    ("Microsoft Exchange Server", Body, r"/owa/(?:auth/)?(\d+\.\d+\.\d+)[\d.]*/"),
    ("Microsoft SharePoint", Header, r"^microsoftsharepointteamservices: (\d[\d.]*)"),
    ("Nextcloud", Title, r"^(?:.* [–-] )?Nextcloud$"),
    ("Nextcloud", Cookie, r"^nc_sameSiteCookie"),
    ("Nextcloud", Page("status.php"), r#""versionstring":"([^"]+)"#),
    ("ownCloud", Title, r"^(?:.* [–-] )?ownCloud$"),
    ("ownCloud", Page("status.php"), r#""versionstring":"([^"]+)"#),
    ("SmarterMail", Title, r"^SmarterMail"),
    ("SmarterMail", Body, r#"stProductVersion[^"\n]*"(\d[\d.]*)""#),
    ("Tiny File Manager", Title, r"(?:^|\| )Tiny File Manager"),
    ("CrushFTP", Title, r"^CrushFTP"),
    ("OpenCATS", Title, r"^(?:OpenCATS|opencats)\b"),
    ("OpenCATS", Detail, r"\bVersion (\d[\d.]*)"),
    ("OpenEMR", Title, r"^OpenEMR"),
    ("OpenEMR", Page("admin.php"), r"\b(\d\.\d\.\d)\b"),
    ("vtiger CRM", Title, r"(?i)^vtiger CRM(?: (\d[\d.]*))?"),
    ("vtiger CRM", Body, r"(?i)powered by vtiger CRM(?: -)? ?(\d[\d.]*)?"),
    ("SuiteCRM", Title, r"^SuiteCRM"),
    ("SugarCRM", Title, r"^SugarCRM"),
    ("Dolibarr", Cookie, r"^DOLSESSID_"),
    ("Dolibarr", Title, r"@ (\d+\.\d+\.\d+)$"),
    ("Dolibarr", Detail, r"Dolibarr (\d+\.\d+\.\d+)"),
    ("Odoo", Generator, r"^Odoo"),
    ("osTicket", Cookie, r"^OSTSESSID$"),
    ("GLPI", Cookie, r"^glpi_"),
    ("GLPI", Detail, r"GLPI(?: version)? (\d+\.\d+\.\d+)"),
    ("Redmine", Cookie, r"^_redmine_session$"),
    ("Mantis Bug Tracker", Body, r"(?i)powered by <a[^>]*mantisbt\.org[^>]*>"),
    ("Mantis Bug Tracker", Cookie, r"^MANTIS_"),
    ("Bugzilla", Body, r#"(?i)(?:bugzilla[^<]{0,30} |header_addl_info">)version (\d[\w.]*)"#),
    ("Request Tracker", Body, r"RT (\d+\.\d+\.\d+)\S* .{0,80}?(?i:best ?practical)"),
    ("qdPM", Title, r"^qdPM\b"),
    ("qdPM", Detail, r"qdPM (\d[\d.]*)"),
    ("LimeSurvey", Generator, r"^LimeSurvey"),
    ("LimeSurvey", Page("docs/release_notes.txt"), r"Changes from [\d.]+ .{0,40}?to (\d[\d.]*)"),
    // Admin panels and monitoring
    ("phpMyAdmin", Body, r#"PMA_VERSION:\s*"(\d[\w.-]*)"#),
    ("phpMyAdmin", Body, r"(?:phpmyadmin\.css\.php|messages\.php)\?[^\x22']*\bv=(\d[\w.-]*)"),
    ("phpMyAdmin", Title, r"(?:^|\| )phpMyAdmin\b(?: (\d[\w.-]*))?"),
    ("phpMyAdmin", Cookie, r"^(?:phpMyAdmin|pma_lang)"),
    ("phpMyAdmin", Page("doc/html/index.html"), r"phpMyAdmin (\d[\w.-]*) documentation"),
    ("phpMyAdmin", Page("README"), r"Version (\d[\w.-]*)"),
    ("phpMyAdmin", Page("Documentation.html"), r"phpMyAdmin (\d[\w.-]*) - Documentation"),
    ("Adminer", Title, r"- Adminer$"),
    ("Adminer", Cookie, r"^adminer_(?:sid|key)$"),
    ("Adminer", Body, r#"adminer\.org[^>]*>.{0,80}?class=["']version["']>\s*(\d[\d.]*)"#),
    ("phpPgAdmin", Title, r"^phpPgAdmin"),
    ("phpLDAPadmin", Title, r"^phpLDAPadmin(?: \((\d[\d.]*)\))?"),
    ("phpLiteAdmin", Body, r"phpLiteAdmin(?:</span> <span id=.version.>| )v(\d[\d.]*)"),
    ("phpIPAM", Body, r"phpIPAM[^<\[]{0,30}\[v(\d[\d.]*)\]"),
    ("OpenNetAdmin", Title, r"^OpenNetAdmin"),
    ("OpenNetAdmin", Body, r"(?s)OpenNetAdmin.*?(?:Your version\s*=|OpenNetAdmin -) v(\d[\d.]*)"),
    ("Supervisor", Title, r"^Supervisor Status$"),
    ("Supervisor", Detail, r"Supervisor</a> <span>(\d[\d.]*)</span>"),
    ("Webmin", Title, r"^Login to Webmin|Webmin (\d\.\d+) on"),
    ("Usermin", Title, r"^Login to Usermin"),
    ("cPanel", Title, r"^(?:cPanel|WHM) Login"),
    ("Plesk", Title, r"^(?:Parallels )?Plesk\b(?: [A-Za-z]+)* ?(\d[\d.]*)?"),
    ("Plesk", Header, r"^x-powered-by: Plesk(?:Lin|Win)"),
    ("ISPConfig", Title, r"^(?:Welcome to )?ISPConfig"),
    ("Ajenti", Title, r"^Ajenti"),
    ("Froxlor", Title, r"(?i)^froxlor"),
    ("CWP", Title, r"^(?:CWP|CentOS WebPanel|Login \| Control ?WebPanel)"),
    ("Proxmox VE", Title, r"(?:^|- )Proxmox Virtual Environment$"),
    ("XAMPP", Body, r"Welcome to XAMPP(?: for \w+)?!?(?: (\d[\d.]*))?"),
    ("Jenkins", Header, r"^x-jenkins: (\S+)"),
    ("Jenkins", Title, r"\[Jenkins\]"),
    ("TeamCity", Header, r"^teamcity-node-id: "),
    ("TeamCity", Cookie, r"^TCSESSIONID$"),
    ("TeamCity", Title, r"(?:^|&mdash; |— )TeamCity$"),
    ("TeamCity", Detail, r"\b(\d+\.\d+(?:\.\d+)?) \(build \d+\)"),
    ("GitLab", Cookie, r"^_gitlab_session$"),
    ("GitLab", Title, r"(?:^|· )GitLab$"),
    ("GitLab", Page("help"), r"GitLab (?:Community|Enterprise) Edition[^\d]{0,120}(\d+\.\d+\.\d+)"),
    ("Gitea", Body, r"Gitea(?:</a>)? Version: (?:<a[^>]*>)?(\d[\w.+-]*)"),
    ("Gitea", Cookie, r"^i_like_gitea$"),
    ("Gitea", Title, r"^Gitea: Git with"),
    ("Gitea", Page("api/v1/version"), r#""version":"([^"]+)"#),
    ("Gogs", Body, r"Gogs Version: (\d[\w.]*)"),
    ("Gogs", Cookie, r"^i_like_gog(?:s|its)$"),
    ("GitList", Title, r"^GitList"),
    ("SonarQube", Title, r"^SonarQube"),
    ("SonarQube", Page("api/server/version"), r"^(\d[\d.]*)\s*$"),
    ("Sonatype Nexus", Title, r"^(?:Sonatype )?Nexus Repository Manager"),
    ("Sonatype Nexus", Page("service/local/status"), r"<version>(\d[\w.-]*)</version>"),
    ("Portainer", Title, r"^Portainer"),
    ("Portainer", Page("api/status"), r#""Version":"([^"]+)"#),
    ("Grafana", Body, r#""subTitle":"Grafana v(\d[\w.+-]*)"#),
    ("Grafana", Title, r"^Grafana$"),
    ("Grafana", Cookie, r"^grafana_session"),
    ("Grafana", Page("api/health"), r#""version":\s*"([^"]+)"#),
    ("Kibana", Header, r"^kbn-version: (\S+)"),
    ("Kibana", Body, r"&quot;version&quot;:&quot;(\d[\d.]*)&quot;,&quot;b(?:uildNumber|ranch)&quot;"),
    ("Kibana", Header, r"^kbn-(?:name|license-sig|xpack-sig): "),
    ("Kibana", Title, r"(?:^|- )Kibana$"),
    ("Kibana", Page("api/status"), r#""version":\{"number":"(\d[\d.]*)"#),
    ("Splunk", Body, r"<generator build=.\w+. version=.(\d[\d.]*)"),
    ("Splunk", Cookie, r"^(?:splunkweb_csrf_token|session_id)_\d+$"),
    ("Splunk", Detail, r"Splunk (\d+\.\d+\.\d+)"),
    ("Zabbix", Body, r#"jsLoader\.php\?[^"']*\bver=(\d[\d.]*)"#),
    ("Zabbix", Cookie, r"^zbx_session"),
    ("Zabbix", Title, r"(?:^|: )Zabbix$"),
    ("Zabbix", Detail, r"Zabbix (\d+\.\d+\.\d+)"),
    ("Cacti", Body, r"Version (\d[\w.]*) \| \(c\) [\d -]*The Cacti Group|\bcactiVersion\s*=\s*'(\d[\w.]*)"),
    ("Cacti", Title, r"^Login to Cacti"),
    ("Cacti", Page("include/cacti_version"), r"^(\d[\w.]*)"),
    ("Nagios XI", Title, r"^Nagios XI\b|\bNagios XI$"),
    ("Nagios XI", Detail, r#"name="version" value="([\w.]+)"#),
    ("Nagios Core", Header, r#"^www-authenticate: .*"Nagios Access""#),
    ("PRTG Network Monitor", Title, r"(?:^|\| )PRTG Network Monitor"),
    ("LibreNMS", Title, r"^LibreNMS\b|\| LibreNMS$"),
    ("Centreon", Title, r"^Centreon"),
    ("Pandora FMS", Title, r"^Pandora FMS"),
    ("Pandora FMS", Body, r#"id="ver_num">\s*v(\d[\w.]*)"#),
    ("rConfig", Body, r"rConfig(?: -)? Version (\d[\d.]*)"),
    ("Maltrail", Body, r"altrail(?:</b>)? \(v(?:<b>)?(\d[\d.]*)"),
    ("NVMS 1000", Title, r"^NVMS-1000"),
    ("Argus Surveillance DVR", Title, r"^Argus Surveillance DVR"),
    ("OpenPLC", Title, r"^OpenPLC"),
    ("PaperCut NG", Title, r"^PaperCut\b"),
    ("PaperCut NG", Detail, r#"class="[^"]*\bversion\b[^"]*"[^>]*>[^<\d]{0,40}(\d+\.\d[\d.]*)"#),
    ("ZoneMinder", Title, r"^(?:ZM - |ZoneMinder)"),
    ("ManageEngine ServiceDesk Plus", Title, r"^ManageEngine ServiceDesk Plus"),
    ("ManageEngine ServiceDesk Plus", Detail, r"ServiceDesk Plus(?:</a>)?(?:\s|&nbsp;|\|)+(\d+\.\d+)"),
    ("ManageEngine OpManager", Title, r"^(?:ManageEngine )?OpManager"),
    ("ManageEngine Desktop Central", Title, r"^ManageEngine (?:Desktop|Endpoint) Central(?: (\d+))?"),
    ("ManageEngine ADSelfService Plus", Title, r"^(?:ManageEngine (?:- )?)?ADSelfService Plus"),
    ("SolarWinds Orion", Title, r"^SolarWinds Orion"),
    ("pfSense", Title, r"^pfSense\b"),
    ("OPNsense", Title, r"^OPNsense\b|\| OPNsense$"),
    ("Pi-hole", Header, r"^x-pi-hole: "),
    ("Pi-hole", Body, r"(?s)Pi-hole(?: Version)?\s*</(?:b|strong)>\s*(?:<a[^>]*>)?\s*v(\d[\d.]*)"),
    ("FreePBX", Title, r"^FreePBX\b"),
    ("FreePBX", Detail, r"load_version=(\d[\d.]*)"),
    ("Elastix", Title, r"^Elastix"),
    ("Openfire", Title, r"^Openfire"),
    ("Openfire", Body, r"Openfire, \w+: (\d[\d.]*)"),
    ("Atlassian Confluence", Body, r#"name="ajs-version-number" content="(\d[\d.]*)"#),
    ("Atlassian Confluence", Header, r"^x-confluence-request-time: "),
    ("Atlassian Confluence", Title, r"- Confluence$"),
    ("Atlassian Jira", Body, r#"data-name="jira" data-version="(\d[\d.]*)"#),
    ("Atlassian Jira", Cookie, r"^atlassian\.xsrf\.token$"),
    ("Atlassian Jira", Title, r"(?i)^System Dashboard - .*\bjira\b"),
    ("Bitbucket", Cookie, r"^BITBUCKETSESSIONID$"),
    ("Bitbucket", Title, r"- Bitbucket$"),
    ("Mattermost", Header, r"^x-version-id: (\d+\.\d+\.\d+)"),
    ("Rocket.Chat", Title, r"^Rocket\.Chat"),
    ("Rocket.Chat", Page("api/info"), r#""version":"([^"]+)"#),
    ("GeoServer", Title, r"^GeoServer"),
    (
        "GeoServer",
        Page("web/wicket/bookmarkable/org.geoserver.web.AboutGeoServerPage"),
        r#"id="version">(\d[\d.]*)"#,
    ),
    ("AWStats", Body, r"Advanced Web Statistics (\d[\d.]*)"),
    ("H2 Database", Title, r"^H2 Console"),
    ("n8n", Title, r"^n8n\b"),
    ("n8n", Page("rest/settings"), r#""versionCli":"(\d[\d.]*)"#),
    ("Metabase", Title, r"^Metabase$"),
    ("Metabase", Detail, r#""tag":"v(\d[\d.]*)"#),
    ("Jupyter Notebook", Title, r"^(?:Jupyter|Home Page - Select or create a notebook)"),
    ("Jupyter Notebook", Page("api"), r#"^\{"version":\s*"([^"]+)"#),
    ("Langflow", Title, r"^Langflow$"),
    ("Langflow", Page("api/v1/version"), r#""version":"([^"]+)"#),
    ("Flowise", Title, r"^Flowise"),
    // Apache projects and data platforms
    ("Apache Solr", Title, r"^Solr Admin"),
    ("Apache Solr", Detail, r#"(?:/|")(?:img|js|css|libs)/[^"']*\?_=(\d+\.\d+\.\d+)"#),
    ("Apache Solr", Page("admin/info/system?wt=json"), r#""solr-spec-version":"(\d[\d.]*)"#),
    ("Apache ActiveMQ", Title, r"^Apache ActiveMQ"),
    ("Apache ActiveMQ", Header, r#"^www-authenticate: .*"ActiveMQRealm""#),
    ("Apache OFBiz", Cookie, r"^OFBiz\.Visitor$"),
    ("Apache OFBiz", Body, r"OFBiz\.?</a>\s*Release\s*(?:release)?(\d[\d.]*)"),
    ("Apache Axis2", Title, r"^(?:Login to )?Axis2\b"),
    ("Apache Airflow", Title, r"^Airflow(?:$| - | 404)|- Airflow$"),
    ("Apache Airflow", Page("api/v1/version"), r#""version":\s*"([^"]+)"#),
    ("Apache Superset", Title, r"^Superset"),
    ("Apache Flink", Title, r"^Apache Flink"),
    ("Apache Flink", Page("config"), r#""flink-version":"([^"]+)"#),
    ("Hadoop YARN", Title, r"^All Applications$"),
    ("Hadoop YARN", Page("ws/v1/cluster/info"), r#""hadoopVersion":\s*"(\d[\d.]*)"#),
    ("Hadoop", Title, r"^(?:Namenode information|Hadoop .*)$"),
    ("Apache Spark", Title, r"^Spark (?:Master|Worker|History)"),
    ("Apache Spark", Body, r#"/spark-logo[^>]*>\s*(?:</a>\s*)?<span class="version"[^>]*>(\d[\d.]*)"#),
    ("Apache NiFi", Title, r"^NiFi"),
    ("Apache NiFi", Page("nifi-api/flow/about"), r#""version":"([^"]+)"#),
    ("RabbitMQ", Title, r"^RabbitMQ Management"),
    // Programming interfaces
    ("Elasticsearch", Body, r#""cluster_name"[^{]*"version"\s*:\s*\{\s*"number"\s*:\s*"(\d[\w.-]*)"#),
    ("OpenSearch", Body, r#""distribution"\s*:\s*"opensearch",\s*"number"\s*:\s*"(\d[\w.-]*)"#),
    ("Elasticsearch", Header, r"^x-elastic-product: Elasticsearch"),
    ("CouchDB", Body, r#""couchdb":"Welcome".*?"version":"(\d[\w.-]*)"#),
    ("Node.js", Body, r"^WebSockets request was expected"),
    ("Node.js", Page("json/version"), r#""Browser": "node\.js/v(\d[\w.-]*)""#),
    ("Google Chrome", Body, r#""Browser": "(?:Headless)?Chrome/(\d[\d.]*)""#),
    ("Docker", Body, r#""Version":"(\d[\w.-]*)","ApiVersion":"#),
    ("Docker", Header, r"^docker-experimental: "),
    ("Docker", Page("version"), r#""Version":"(\d[\w.-]*)","ApiVersion":"#),
    ("Docker Registry", Header, r"^docker-distribution-api-version: "),
    ("Kubernetes", Body, r#""gitVersion":\s*"v(\d[\d.]*)"#),
    ("Kubernetes", Body, r#"(?s)"kind":\s*"Status".*"system:anonymous"#),
    ("Kubernetes", Title, r"^Kubernetes Dashboard"),
    ("Kubernetes", Page("version"), r#""gitVersion":\s*"v(\d[\d.]*)"#),
    ("etcd", Body, r#""etcdserver":"(\d[\d.]*)"#),
    ("InfluxDB", Header, r"^x-influxdb-version: v?(\d\S*)"),
    ("Prometheus", Title, r"^Prometheus Time Series"),
    ("Prometheus", Page("api/v1/status/buildinfo"), r#""version":"([^"]+)"#),
    ("HashiCorp Consul", Title, r"^Consul(?: by HashiCorp)?$"),
    ("HashiCorp Consul", Body, r"^Consul Agent|CONSUL_VERSION: (\d[\d.]*)"),
    ("HashiCorp Vault", Body, r#"name="vault/config/environment""#),
    ("HashiCorp Vault", Page("v1/sys/health"), r#""version":"([^"]+)"#),
    ("HashiCorp Nomad", Body, r#"name="nomad-ui/config/environment""#),
    ("HashiCorp Nomad", Page("v1/agent/self"), r#""Version":\s*"(\d[\d.]*)"#),
    ("MinIO", Title, r"^MinIO (?:Browser|Console)"),
    ("Neo4j", Body, r#""neo4j_version"\s*:\s*"([^"]+)"#),
    ("Ollama", Body, r"^Ollama is running"),
    ("Ollama", Page("api/version"), r#""version":"([^"]+)"#),
    ("MongoDB", Body, r"trying to access MongoDB over HTTP on the native driver port"),
    // Gateways and devices
    ("Citrix Gateway", Title, r"(?i)^(?:citrix|netscaler) (?:gateway|adc|aaa|login)"),
    ("Fortinet FortiOS", Cookie, r"^SVPNCOOKIE$"),
    ("Fortinet FortiOS", Title, r"^FortiGate"),
    ("F5 BIG-IP", Title, r"^BIG-IP"),
    ("Pulse Connect Secure", Cookie, r"^DSSignInURL$"),
    ("Cisco ASA", Cookie, r"^webvpn"),
    ("VMware ESXi", Title, r"ID_EESX_Welcome|^(?:Welcome to )?VMware ESXi(?: (\d[\d.]*))?"),
    ("VMware vCenter Server", Title, r"ID_VC_Welcome|^(?:Welcome to )?VMware v(?:Center|Sphere)"),
    ("MikroTik RouterOS", Title, r"^RouterOS\b"),
    ("MikroTik RouterOS", Detail, r"RouterOS v(\d[\d.]*)"),
    ("DD-WRT", Title, r"^DD-WRT"),
    ("Synology DiskStation", Title, r"\bSynology\b.*DiskStation"),
];

/// Products that say too little without a version to search exploits for. The user is told what
/// the site is built with instead.
const PLUMBING: [&str; 15] = [
    "PHP",
    "ASP.NET",
    "Express",
    "Ruby on Rails",
    "Django",
    "Laravel",
    "Symfony",
    "CodeIgniter",
    "CakePHP",
    "Spring Boot",
    "Varnish",
    "Squid",
    "Next.js",
    "OpenSSL",
    "Passenger",
];

/// Names in the `Server` header, and what exploit titles call them.
const SERVERS: &[(&str, &str)] = &[
    ("Apache", "Apache httpd"),
    ("Microsoft-IIS", "Microsoft IIS"),
    ("Microsoft-HTTPAPI", "Microsoft HTTPAPI"),
    ("nginx", "nginx"),
    ("openresty", "OpenResty"),
    ("lighttpd", "lighttpd"),
    ("LiteSpeed", "LiteSpeed"),
    ("Jetty", "Jetty"),
    ("WildFly", "WildFly"),
    ("JBoss-EAP", "JBoss"),
    ("MiniServ", "Webmin"),
    ("HFS", "Rejetto HttpFileServer"),
    ("GoAhead-Webs", "GoAhead"),
    ("Werkzeug", "Werkzeug"),
    ("CouchDB", "CouchDB"),
    ("Splunkd", "Splunk"),
    ("PRTG", "PRTG Network Monitor"),
    ("Nexus", "Sonatype Nexus"),
    ("Artifactory", "JFrog Artifactory"),
    ("MinIO", "MinIO"),
    ("Docker", "Docker"),
    ("OpenSSL", "OpenSSL"),
    ("PHP", "PHP"),
    ("mod_ssl", "Apache mod_ssl"),
    ("mod_jk", "Apache mod_jk"),
    ("aiohttp", "aiohttp"),
    ("miniupnpd", "MiniUPnPd"),
    ("WebLogic Server", "Oracle WebLogic Server"),
    ("GlassFish Server Open Source Edition", "GlassFish"),
    ("Oracle GlassFish Server", "GlassFish"),
    ("Sun GlassFish Enterprise Server", "GlassFish"),
    ("Oracle HTTP Server Powered by Apache", "Apache httpd"),
    ("Apache-AdvancedExtranetServer", "Apache httpd"),
];

struct Rule {
    product: &'static str,
    version: &'static str,
    at: At,
    pattern: Regex,
}

static COMPILED: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    let rule = |&(name, at, pattern): &(&'static str, At, &str)| {
        let (product, version) = name.split_once('/').unwrap_or((name, ""));
        Rule { product, version, at, pattern: Regex::new(pattern).expect("built-in pattern") }
    };
    RULES.iter().map(rule).collect()
});

/// The source of software that the `Server` header names, so it runs the whole port.
pub const SERVER: &str = "server header";

/// Everything one answer says about the software behind it.
pub fn identify(res: &Response) -> Vec<Software> {
    let headers: Vec<String> =
        res.headers.iter().map(|(name, value)| format!("{}: {value}", name.to_ascii_lowercase())).collect();
    let cookies: Vec<&str> = res.header_all("set-cookie").filter_map(|c| c.split('=').next()).collect();
    let text = String::from_utf8_lossy(&res.body[..res.body.len().min(256 * 1024)]);
    let title = res.title().unwrap_or_default();
    let generators = generators(&text);

    let mut found: Vec<Software> = Vec::new();
    for value in res.header_all("server") {
        read_server(value, &mut found);
    }
    for rule in COMPILED.iter() {
        let (seen, source) = match rule.at {
            Header => (headers.iter().find_map(|h| rule.pattern.captures(h)), "http header"),
            Cookie => (cookies.iter().find_map(|c| rule.pattern.captures(c)), "cookie"),
            Generator => (generators.iter().find_map(|g| rule.pattern.captures(g)), "page source"),
            Title => (rule.pattern.captures(&title), "page title"),
            Detail if found.iter().all(|s| s.product != rule.product) => continue,
            Body | Detail => (rule.pattern.captures(&text), "page source"),
            Page(_) => continue,
        };
        if let Some(seen) = seen {
            let version = seen.iter().skip(1).flatten().next().map_or(rule.version, |m| m.as_str());
            merge(&mut found, Software::new(rule.product, tidy(rule.product, version), source));
        }
    }
    // Atlassian products are built with Struts, but patched on their own.
    if found.iter().any(|s| s.product.starts_with("Atlassian")) {
        found.retain(|s| s.product != "Apache Struts");
    }
    found
}

/// Pages, relative to the product's folder, that tell its version.
pub fn version_pages(product: &str) -> impl Iterator<Item = &'static str> {
    COMPILED.iter().filter(move |r| r.product == product).filter_map(|r| match r.at {
        Page(path) => Some(path),
        _ => None,
    })
}

/// Read the version from one of the [`version_pages`].
pub fn read_version(product: &str, path: &str, res: &Response) -> Option<String> {
    let rule = COMPILED.iter().find(|r| r.product == product && matches!(r.at, Page(p) if p == path))?;
    let text = String::from_utf8_lossy(&res.body[..res.body.len().min(64 * 1024)]);
    let seen = rule.pattern.captures(&text)?;
    seen.iter().skip(1).flatten().next().map(|m| tidy(product, m.as_str()))
}

/// Without a version there is no point in searching exploits for this.
pub fn is_plumbing(product: &str) -> bool {
    PLUMBING.contains(&product)
}

/// Add a product, or learn a better version of one that is already there.
pub fn merge(found: &mut Vec<Software>, new: Software) {
    match found.iter_mut().find(|s| s.product == new.product) {
        // "7.54" says more than "7", but a different number does not replace the first one.
        Some(old) if new.version.len() > old.version.len() && new.version.starts_with(&old.version) => {
            *old = new
        }
        Some(_) => {}
        None => found.push(new),
    }
}

fn tidy(product: &str, version: &str) -> String {
    // Roundcube writes 1.4.7 as 10407.
    if product == "Roundcube"
        && let Ok(n) = version.parse::<u32>()
    {
        return format!("{}.{}.{}", n / 10000, n / 100 % 100, n % 100);
    }
    printable(version.as_bytes(), 40).trim_end_matches(['.', ',', '-']).to_string()
}

/// "Apache/2.2.8 (Ubuntu) DAV/2 PHP/5.2.4" names Apache httpd and PHP.
pub(crate) fn read_server(value: &str, found: &mut Vec<Software>) {
    static FIRST: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^([A-Za-z][\w .+-]{0,40}?)[/ (]+v?(\d[\w.+-]*)").unwrap());
    static NEXT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"([A-Za-z][\w.+-]*)/v?(\d[\w.+-]*)").unwrap());
    // Names of the system or the language around the web server, not of the server itself.
    static NOISE: LazyLock<Regex> = LazyLock::new(|| {
        let names = "linux|ubuntu|debian|fedora|freebsd|darwin|unknown|c?python|servlet|awselb|squid";
        let parts = "wsgiserver|basehttp|simplehttp|apache[- ]coyote|web-?server|server";
        Regex::new(&format!(r"(?i)^(?:{names}|{parts})\b|upnp$")).unwrap()
    });
    let known =
        |name: &str| SERVERS.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, product)| *product);
    let mut add = |product: &str, version: &str| {
        merge(found, Software::new(product, tidy(product, version), SERVER));
    };
    let value = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let first = FIRST.captures(&value);
    match &first {
        Some(first) if NOISE.is_match(&first[1]) => {}
        Some(first) => add(known(&first[1]).unwrap_or(&first[1]), &first[2]),
        None => {
            if let Some(product) = value.split([' ', '/', '(']).next().and_then(known) {
                add(product, "");
            }
        }
    }
    for next in NEXT.captures_iter(&value) {
        // Since Apache 2.0 mod_ssl is part of Apache and just repeats its version.
        let repeated = &next[1] == "mod_ssl" && first.as_ref().is_some_and(|f| f[2] == next[2]);
        if let Some(product) = known(&next[1]).filter(|_| !repeated) {
            add(product, &next[2]);
        }
    }
}

/// The operating system, when the `Server` header gives it away.
pub fn os_hint(res: &Response) -> Option<&'static str> {
    const HINTS: [(&str, &str); 13] = [
        ("Microsoft-IIS", "Windows"), // detect::os knows which one
        ("Microsoft-HTTPAPI", "Windows"),
        ("(Win", "Windows"),
        ("Ubuntu", "Ubuntu"),
        ("Debian", "Debian"),
        ("CentOS", "CentOS"),
        ("Red Hat", "Red Hat"),
        ("Red-Hat", "Red Hat"),
        ("Fedora", "Fedora"),
        ("SUSE", "SUSE"),
        ("FreeBSD", "FreeBSD"),
        ("(Amazon", "Amazon Linux"),
        ("ubuntu", "Ubuntu"),
    ];
    let text = format!("{} {}", res.header("server").unwrap_or(""), res.header("x-powered-by").unwrap_or(""));
    HINTS.iter().find(|(sign, _)| text.contains(sign)).map(|(_, os)| *os)
}

/// The contents of every `<meta name="generator">` tag.
fn generators(text: &str) -> Vec<String> {
    static META: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)<meta[^>]*\bname\s*=\s*["']?generator\b[^>]*>"#).unwrap());
    static CONTENT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)\bcontent\s*=\s*(?:"([^"]*)|'([^']*)|([^\s>]+))"#).unwrap());
    let content = |tag: &str| {
        let seen = CONTENT.captures(tag)?;
        seen.iter().skip(1).flatten().next().map(|m| unescape(m.as_str().trim()))
    };
    META.find_iter(text).filter_map(|tag| content(tag.as_str())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Headers separated by newlines, then the body: "generator: X" is short for the meta tag.
    fn labels(headers: &str, body: &str) -> Vec<String> {
        let headers = headers.lines().filter_map(|l| l.split_once(": "));
        let headers = headers.map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let res = Response { status: 200, headers, body: body.into() };
        identify(&res).iter().map(Software::label).collect()
    }

    #[test]
    fn server_headers() {
        let server = |value: &str| labels(&format!("Server: {value}"), "").join(", ");
        for (value, expected) in [
            ("Apache/2.2.8 (Ubuntu) DAV/2", "Apache httpd 2.2.8"),
            ("Apache/2.4.6 (CentOS) mod_ssl/2.4.6 PHP/5.4.16", "Apache httpd 2.4.6, PHP 5.4.16"),
            (
                "Apache/1.3.20 (Unix)  (Red-Hat/Linux) mod_ssl/2.8.4 OpenSSL/0.9.6b",
                "Apache httpd 1.3.20, Apache mod_ssl 2.8.4, OpenSSL 0.9.6b",
            ),
            ("Apache", "Apache httpd"),
            ("nginx/1.18.0 (Ubuntu)", "nginx 1.18.0"),
            ("Microsoft-IIS/7.5", "Microsoft IIS 7.5"),
            ("MiniServ/1.910", "Webmin 1.910"),
            ("nostromo 1.9.6", "nostromo 1.9.6"),
            ("HFS 2.3", "Rejetto HttpFileServer 2.3"),
            ("Easy File Sharing Web Server v7.2", "Easy File Sharing Web Server 7.2"),
            ("Werkzeug/2.0.2 Python/3.8.10", "Werkzeug 2.0.2"),
            ("Jetty(9.4.43.v20210629)", "Jetty 9.4.43.v20210629"),
            ("Apache-Coyote/1.1", "Apache Tomcat"),
            ("Apache Coyote/1.0", "Apache Tomcat"),
            ("GlassFish Server Open Source Edition  4.1 ", "GlassFish 4.1"),
            ("WSGIServer/0.2 CPython/3.8.5", ""),
            ("Python/3.9 aiohttp/3.9.1", "aiohttp 3.9.1"),
            ("Linux/2.4.21 UPnP/1.0 miniupnpd/1.0", "MiniUPnPd 1.0"),
            ("Ubuntu/10.04 UPnP/1.0", ""),
            ("mystery", ""),
            ("", ""),
        ] {
            assert_eq!(server(value), expected, "{value}");
        }
    }

    #[test]
    fn versions_are_found_wherever_they_hide() {
        let generator = |text: &str| format!("<meta name=\"generator\" content=\"{text}\" />");
        for (headers, body, expected) in [
            ("", generator("WordPress 5.2.3"), "WordPress 5.2.3"),
            ("", "<META content='Drupal 8 (https://www.drupal.org)' NAME=Generator>".into(), "Drupal 8"),
            ("X-Generator: Drupal 7 (http://drupal.org)", String::new(), "Drupal 7"),
            ("", generator("Joomla! - Open Source Content Management"), "Joomla"),
            ("", generator("MediaWiki 1.31.1"), "MediaWiki 1.31.1"),
            ("X-Jenkins: 2.121.1", String::new(), "Jenkins 2.121.1"),
            ("Set-Cookie: PHPSESSID=x; path=/", String::new(), "PHP"),
            ("X-Powered-By: PHP/8.1.0-dev", String::new(), "PHP 8.1.0-dev"),
            ("", "<h1>HTTP Status 404</h1><h3>Apache Tomcat/9.0.30</h3>".into(), "Apache Tomcat 9.0.30"),
            ("", r#"rcmail.set_env({"rcversion":10610,"#.into(), "Roundcube 1.6.10"),
            ("", "Version 1.2.22 | (c) 2004-2022 - The Cacti Group".into(), "Cacti 1.2.22"),
            (
                "",
                "{\n \"name\" : \"x\",\n \"cluster_name\" : \"y\",\n \"version\" : {\n \"number\" : \"1.4.2\"".into(),
                "Elasticsearch 1.4.2",
            ),
            (
                "",
                "{\n \"cluster_name\" : \"y\",\n \"version\" : {\n \"distribution\" : \"opensearch\",\n \"number\" : \"2.11.0\"".into(),
                "OpenSearch 2.11.0",
            ),
            ("", r#"{"couchdb":"Welcome","uuid":"x","version":"1.6.0"}"#.into(), "CouchDB 1.6.0"),
            ("", "<title>opencats - Login</title><span>Version 0.9.4 Countach</span>".into(), "OpenCATS 0.9.4"),
            ("", r#"<title>Metabase</title>{"date":"2023-06-29","tag":"v0.46.6"}"#.into(), "Metabase 0.46.6"),
            ("", r#"<title>Solr Admin</title><link href="css/angular/common.css?_=8.1.1">"#.into(), "Apache Solr 8.1.1"),
            (
                "",
                r#"<title>Spark Master at spark://x:7077</title><img src="/static/spark-logo-77x50px-hd.png"/><span class="version" style="x">3.0.1</span>"#.into(),
                "Apache Spark 3.0.1",
            ),
            ("", "<title>Airflow - DAGs</title>".into(), "Apache Airflow"),
            ("", "<title>Login – Nextcloud</title>".into(), "Nextcloud"),
            ("", "<title>zipper: Zabbix</title>".into(), "Zabbix"),
            ("", "<title>x / localhost | phpMyAdmin 4.8.1</title>".into(), "phpMyAdmin 4.8.1"),
            (
                "",
                "RT 4.4.4+dfsg-2ubuntu1 (Debian) Copyright 1996-2019 <a href=\"http://www.bestpractical.com?rt=4\">".into(),
                "Request Tracker 4.4.4",
            ),
            ("", r#"<title>Bugzilla Main Page</title><span class="header_addl_info">version 5.0.4</span>"#.into(), "Bugzilla 5.0.4"),
            ("X-Powered-By: Servlet/3.0; JBossAS-6", String::new(), "JBoss 6"),
            ("X-Powered-By: Servlet 2.4; JBoss-4.2.3.GA (build: x)/JBossWeb-2.0", String::new(), "JBoss 4.2.3"),
            ("", "<h1>:)</h1><p> ThinkPHP V5<br/>".into(), "ThinkPHP 5"),
            ("", "ThinkPHP</a> <span>V5.0.20</span>".into(), "ThinkPHP 5.0.20"),
            (
                "Server: Medusa/1.12",
                "<title>Supervisor Status</title><a href=\"http://supervisord.org\">Supervisor</a> <span>3.3.2</span>".into(),
                "Medusa 1.12, Supervisor 3.3.2",
            ),
            ("", r#"{"etcdserver":"3.3.13","etcdcluster":"3.3.0"}"#.into(), "etcd 3.3.13"),
            ("", r#"<meta name="Author" content="Copyright (c) 1995-2006 Adobe Systems">"#.into(), "Adobe ColdFusion 8"),
            ("", "<title>OpenNetAdmin :: 0wn</title> Your version    = v18.1.1<br>".into(), "OpenNetAdmin 18.1.1"),
            ("", r#"<script>var opts = {PMA_VERSION:"4.8.1",auth_type:"#.into(), "phpMyAdmin 4.8.1"),
            (
                "X-Confluence-Request-Time: 1",
                r#"<meta name="ajs-version-number" content="7.13.6"><form action="/dologin.action">"#.into(),
                "Atlassian Confluence 7.13.6",
            ),
            ("", "<p>nothing special</p>".into(), ""),
        ] {
            assert_eq!(labels(headers, &body).join(", "), expected, "{headers} {body}");
        }
    }

    #[test]
    fn a_page_about_a_product_is_not_the_product() {
        for body in [
            r#"<title>Stock list</title> ACME stock list <span class="version">2.4.1</span>"#,
            "<title>Time sheets</title> Version 1.0 | (c) 2021 ACME GmbH",
            r#"{"name":"myapp","tag":"v1.2.3"}"#,
            r#"<title>Shop</title><script src="/js/app.js?_=2.4.1"></script>"#,
            "<title>How to install Nextcloud and Zabbix behind pfSense - Bob's blog</title> Zabbix 6.0.1",
            "<title>Airflow Systems - Ventilation</title>",
            "<title>Vault</title> Enter the code",
            "<title>Our plan</title> GLPI 10.0.2, Dolibarr 17.0.0, Splunk 9.0.1, RouterOS v7.1, opencats Version 1.0",
        ] {
            assert_eq!(labels("", body), [""; 0], "{body}");
        }
        let adminer = r#"<title>Login - Adminer</title><a href='https://www.adminer.org/' target="_blank"
            rel="noreferrer noopener" id='h1'>Adminer</a> <span class="version">4.8.1</span>"#;
        assert_eq!(labels("Set-Cookie: adminer_sid=1", adminer), ["Adminer 4.8.1"]);
        // A version without its product would never be looked at.
        for (i, rule) in COMPILED.iter().enumerate().filter(|(_, rule)| rule.at == Detail) {
            let earlier = COMPILED[..i].iter().any(|r| r.product == rule.product && !matches!(r.at, Page(_)));
            assert!(earlier, "{}", rule.product);
        }
    }

    #[test]
    fn the_longer_version_wins_but_not_another_one() {
        let mut found = vec![Software::new("Drupal", "7", "http header")];
        merge(&mut found, Software::new("Drupal", "7.54", "/CHANGELOG.txt"));
        merge(&mut found, Software::new("Drupal", "8.1.1", "page source"));
        merge(&mut found, Software::new("Drupal", "", "cookie"));
        assert_eq!(found, [Software::new("Drupal", "7.54", "/CHANGELOG.txt")]);
    }

    #[test]
    fn extra_pages_reveal_what_the_front_page_hides() {
        let read = |product, path, body: &str| {
            assert!(version_pages(product).any(|p| p == path), "{product} {path}");
            read_version(product, path, &Response { status: 200, body: body.into(), ..Default::default() })
        };
        assert_eq!(
            read("Drupal", "CHANGELOG.txt", "\nDrupal 7.54, 2017-02-01\n---").as_deref(),
            Some("7.54")
        );
        assert_eq!(read("SonarQube", "api/server/version", "8.4.0.35506").as_deref(), Some("8.4.0.35506"));
        assert_eq!(read("SonarQube", "api/server/version", "<html>8.4</html>"), None);
        assert_eq!(
            read("Grafana", "api/health", "{\n \"commit\": \"x\",\n \"version\": \"8.3.0\"").as_deref(),
            Some("8.3.0")
        );
    }

    #[test]
    fn hostile_answers_are_harmless() {
        for body in ["<title>", "<meta name=generator", "<meta name=generator content=>", "\u{0}\u{1b}[2J"] {
            labels("Server: \u{1b}[2J/1\nServer: /\nSet-Cookie: =\nX-Powered-By: PHP/\u{1b}[2J", body);
        }
        let evil = labels("X-Powered-By: PHP/5\u{1b}]0;x\u{7}", "");
        assert!(evil.iter().all(|l| !l.contains('\u{1b}')), "{evil:?}");
    }
}
