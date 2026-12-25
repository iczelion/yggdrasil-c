include $(TOPDIR)/rules.mk

PKG_NAME:=yggdrasil-c
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_MAINTAINER:=yggdrasil-c contributors
PKG_LICENSE:=LGPL-3.0-only

# This package lives in openwrt/yggdrasil-c/ inside the yggdrasil-c repo.
# Build/Prepare copies the source tree from YG_SOURCE_DIR (default: the
# repo root two levels up) into PKG_BUILD_DIR, so the package builds both
# in-tree and from an SDK feed copy - override YG_SOURCE_DIR when the
# package directory was copied out of the repo, e.g.:
#   make package/yggdrasil-c/compile YG_SOURCE_DIR=/path/to/yggdrasil-c
YG_SOURCE_DIR:=$(CURDIR)/../..

include $(INCLUDE_DIR)/package.mk

define Package/yggdrasil-c
	SECTION:=net
	CATEGORY:=Network
	SUBMENU:=Routing and Redirection
	TITLE:=Yggdrasil encrypted IPv6 mesh (C implementation)
	URL:=https://yggdrasil-network.github.io/
	DEPENDS:=+libc +kmod-tun
endef

define Package/yggdrasil-c/description
 Yggdrasil is a scalable routing scheme that provides end-to-end encrypted
 IPv6 networking. This package contains the C implementation (yggdrasil-c:
 the yggdrasil-c node daemon and the yggdrasilctl-c admin client) with
 netifd protocol support for OpenWrt. See luci-proto-yggdrasilc for a web
 configuration interface.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(YG_SOURCE_DIR)/src $(YG_SOURCE_DIR)/include \
		$(YG_SOURCE_DIR)/ironwood $(YG_SOURCE_DIR)/third_party \
		$(PKG_BUILD_DIR)/
	$(CP) $(YG_SOURCE_DIR)/Makefile $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR) \
		CC="$(TARGET_CC)" AR="$(TARGET_AR)" \
		CFLAGS="$(TARGET_CFLAGS) -std=gnu17 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE \
			-I$(PKG_BUILD_DIR)/include \
			-I$(PKG_BUILD_DIR)/ironwood/include \
			-I$(PKG_BUILD_DIR)/ironwood/vendor" \
		LDFLAGS="$(TARGET_LDFLAGS)" \
		yggdrasil-c yggdrasilctl-c
endef

define Package/yggdrasil-c/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/lib/netifd/proto
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/yggdrasil-c $(1)/usr/sbin/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/yggdrasilctl-c $(1)/usr/sbin/
	$(INSTALL_BIN) ./files/yggdrasilc.sh $(1)/lib/netifd/proto/yggdrasilc.sh
endef

$(eval $(call BuildPackage,yggdrasil-c))
