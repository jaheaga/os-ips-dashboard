PLUGIN_NAME=		ips-dashboard
PLUGIN_VERSION=		1.3
PLUGIN_REVISION=	0
PLUGIN_NO_ABI=		yes
PLUGIN_COMMENT=		IPS Dashboard - Suricata domain blocking, per-network policies, real-time monitoring
PLUGIN_MAINTAINER=	jaheaga@users.noreply.github.com
PLUGIN_WWW=		https://github.com/jaheaga/os-ips-dashboard
PLUGIN_DEPENDS=		suricata

.include "../../Mk/plugins.mk"
