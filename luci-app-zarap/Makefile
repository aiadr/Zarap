include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for Zarap transparent proxy
LUCI_DEPENDS:=+luci-base +rpcd-mod-ucode xray-core +curl +firewall4 +kmod-nft-tproxy +kmod-nft-socket +ip-full +ss
LUCI_PKGARCH:=all

PKG_NAME:=luci-app-zarap
# Development placeholder. Release builds stamp the published version here:
# PKG_VERSION becomes the build date (YYYY.MM.DD) and PKG_RELEASE counts the
# releases made on that date. See .github/workflows/release.yml.
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-3.0-or-later

define Package/luci-app-zarap/conffiles
/etc/config/zarap
/etc/zarap/
/etc/nftables.d/90-zarap.nft
endef

# Applying a configuration turns off router advertisement and DHCPv6 on the LAN,
# because the capture is IPv4 only and an advertised IPv6 would be a path around
# xray-core. Those are somebody else's settings, so removing the package has to
# hand them back — from the values recorded on the first apply, not from a guess
# at the default.
define Package/luci-app-zarap/prerm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
[ "$$PKG_UPGRADE" = 1 ] && exit 0
# OpenWrt default_prerm stops the packaged zarap init script (policy routing).
# The generated include is a conffile, so an ordinary apk del can retain it.
rules=/etc/nftables.d/90-zarap.nft
backup=
if [ -f "$$rules" ]; then
	backup="$$(mktemp /etc/nftables.d/.zarap.XXXXXX)" || exit 1
	mv -f "$$rules" "$$backup" || exit 1
fi
if ! /etc/init.d/firewall reload; then
	[ -z "$$backup" ] || mv -f "$$backup" "$$rules"
	echo "Zarap: firewall reload failed, IPv6 settings left unchanged" >&2
	exit 1
fi
[ -z "$$backup" ] || rm -f "$$backup"
# Do not stop or disable a separately configured Xray.
if [ "$$(uci -q get xray.config.conffiles)" = /etc/zarap/xray.json ] &&
   [ -z "$$(uci -q get xray.config.confdir)" ]; then
	uci -q set xray.enabled.enabled=0 && uci -q commit xray
	/etc/init.d/xray stop
fi
if [ "$$(uci -q get zarap.main.ipv6_taken)" = 1 ]; then
	for key in ra dhcpv6 ndp; do
		saved="$$(uci -q get "zarap.main.saved_$$key")"
		if [ -z "$$saved" ]; then
			uci -q delete "dhcp.lan.$$key"
		else
			uci -q set "dhcp.lan.$$key=$$saved"
		fi
	done
fi
section="$$(uci -q show dhcp | sed -n 's/^dhcp\.\([^.=]*\)=dnsmasq$$/\1/p' | head -n 1)"
if [ -n "$$section" ]; then
	# При полном перехвате отсутствие saved_dns_* тоже часть снимка.
	if [ "$$(uci -q get zarap.main.dns_taken)" = 1 ]; then
		for key in server noresolv cachesize; do
			saved="$$(uci -q get "zarap.main.saved_dns_$$key")"
			uci -q delete "dhcp.$$section.$$key"
			if [ "$$key" = server ]; then
				for value in $$saved; do
					uci -q add_list "dhcp.$$section.$$key=$$value"
				done
			elif [ -n "$$saved" ]; then
				uci -q set "dhcp.$$section.$$key=$$saved"
			fi
		done
	fi
	# Удаляем только записи, добавленные Zarap.
	if managed="$$(uci -q get zarap.main.managed_dns_servers)"; then
		for entry in $$managed; do
			[ -n "$$entry" ] && uci -q del_list "dhcp.$$section.server=$$entry"
		done
	fi
fi
uci -q commit dhcp || exit 1
# A preserved configuration must take a fresh snapshot after reinstall.
if uci -q get zarap.main >/dev/null; then
	uci -q set zarap.main.enabled=0
	for key in ipv6_taken saved_ra saved_dhcpv6 saved_ndp dns_taken saved_dns_server saved_dns_noresolv saved_dns_cachesize managed_dns_servers; do
		uci -q delete "zarap.main.$$key"
	done
	uci -q commit zarap
fi
/etc/init.d/dnsmasq reload 2>/dev/null
/etc/init.d/odhcpd reload 2>/dev/null
exit 0
endef

define Package/luci-app-zarap/postrm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
[ "$$PKG_UPGRADE" = 1 ] && exit 0
/etc/init.d/rpcd reload 2>/dev/null
exit 0
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
