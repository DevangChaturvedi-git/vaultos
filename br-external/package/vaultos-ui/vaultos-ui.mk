################################################################################
# vaultos-ui: built from this repository's ui/ and apps/ folders
################################################################################
VAULTOS_UI_VERSION = local
VAULTOS_UI_SITE = $(BR2_EXTERNAL_VAULTOS_PATH)/..
VAULTOS_UI_SITE_METHOD = local
VAULTOS_UI_SUBDIR = ui
VAULTOS_UI_LICENSE = Proprietary (our code; vshell links the GPL-3.0 Qt Wayland Compositor), fonts OFL-1.1 and Apache-2.0
VAULTOS_UI_DEPENDENCIES = qt6base qt6declarative vqt6wayland
VAULTOS_UI_CONF_OPTS = -DQT_HOST_PATH=$(HOST_DIR) -DVAULTOS_APPS_DIR=$(@D)/apps
VAULTOS_UI_SUPPORTS_IN_SOURCE_BUILD = NO
VAULTOS_UI_CMAKE_BACKEND = ninja
$(eval $(cmake-package))
