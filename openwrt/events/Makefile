# Optional laboratory variant of the OpenWrt 25.12 packages feed usteer.
include $(TOPDIR)/rules.mk

PKG_NAME:=usteer-roamwatch
PKG_SOURCE_DATE:=2025-10-04
PKG_SOURCE_VERSION:=1d6524c6e6b58853f053c7816249a8f68ad9b0e8
PKG_RELEASE:=3
PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://git.openwrt.org/project/usteer.git
PKG_SOURCE:=usteer-2025.10.04~1d6524c6.tar.zst
PKG_MIRROR_HASH:=5f0525c441a023c07e6cb1b9e895ee0fdd84cd67043a905c2954caaa934e4eb8
PKG_SOURCE_SUBDIR:=usteer-2025.10.04~1d6524c6
PKG_UNPACK=zstdcat $(DL_DIR)/$(PKG_SOURCE) | $(TAR) -xf - --strip-components=1 -C $(PKG_BUILD_DIR)
PKG_BUILD_DEPENDS:=libpcap
PKG_FILE_DEPENDS:=$(CURDIR)/prepare.py $(CURDIR)/rw_capture.h $(CURDIR)/rw_auto.h $(CURDIR)/rw_wire.h $(CURDIR)/roamwatch-event.c
include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/cmake.mk

define Package/usteer-roamwatch
  SECTION:=net
  CATEGORY:=Network
  DEPENDS:=+libubox +libubus +libblobmsg-json +libnl-tiny
  CONFLICTS:=usteer
  # APK needs a negative dependency in addition to the build configuration conflict.
  EXTRA_DEPENDS:=$(if $(CONFIG_USE_APK),!usteer (>=0))
  TITLE:=Private laboratory usteer with bounded RoamWatch event output
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(call Build/Prepare/Default)
	python3 $(CURDIR)/prepare.py $(PKG_BUILD_DIR)
endef

define Build/Compile
	$(call Build/Compile/Default)
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_CPPFLAGS) -std=gnu99 -Wall -o $(PKG_BUILD_DIR)/roamwatch-event $(PKG_BUILD_DIR)/roamwatch-event.c $(TARGET_LDFLAGS)
endef

define Package/usteer-roamwatch/conffiles
/etc/config/usteer
endef

define Package/usteer-roamwatch/install
	$(INSTALL_DIR) $(1)/sbin $(1)/usr/sbin $(1)/usr/libexec $(1)/etc/init.d $(1)/etc/config
	$(INSTALL_CONF) $(PKG_BUILD_DIR)/openwrt/usteer/files/etc/config/usteer $(1)/etc/config/usteer
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/openwrt/usteer/files/etc/init.d/usteer $(1)/etc/init.d/usteer
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/sbin/usteerd $(1)/sbin/usteerd
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/roamwatch-event $(1)/usr/sbin/
	$(INSTALL_BIN) ./roamwatch-event.init $(1)/etc/init.d/roamwatch-event
	$(INSTALL_BIN) ./usteer-rw $(1)/usr/libexec/
endef

$(eval $(call BuildPackage,usteer-roamwatch))
