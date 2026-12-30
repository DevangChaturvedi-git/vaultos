################################################################################
# vqt6wayland: qtwayland without OpenGL (see Config.in)
################################################################################
VQT6WAYLAND_VERSION = $(QT6_VERSION)
VQT6WAYLAND_SITE = $(QT6_SITE)
VQT6WAYLAND_SOURCE = qtwayland-$(QT6_SOURCE_TARBALL_PREFIX)-$(VQT6WAYLAND_VERSION).tar.xz
VQT6WAYLAND_INSTALL_STAGING = YES
VQT6WAYLAND_SUPPORTS_IN_SOURCE_BUILD = NO
VQT6WAYLAND_CMAKE_BACKEND = ninja
VQT6WAYLAND_LICENSE = GPL-3.0 (compositor), LGPL-3.0 or GPL-2.0 or GPL-3.0
VQT6WAYLAND_LICENSE_FILES = LICENSES/GPL-3.0-only.txt LICENSES/LGPL-3.0-only.txt LICENSES/GPL-2.0-only.txt
VQT6WAYLAND_CONF_OPTS = -DQT_HOST_PATH=$(HOST_DIR) -DBUILD_WITH_PCH=OFF -DQT_BUILD_EXAMPLES=OFF \
	-DQT_BUILD_TESTS=OFF -DFEATURE_wayland_client=ON -DFEATURE_wayland_server=ON
VQT6WAYLAND_DEPENDENCIES = qt6base qt6declarative wayland wayland-protocols libxkbcommon host-vqt6wayland
HOST_VQT6WAYLAND_CONF_OPTS = -DFEATURE_wayland_client=OFF -DFEATURE_wayland_server=OFF
HOST_VQT6WAYLAND_DEPENDENCIES = host-qt6base

$(eval $(cmake-package))
$(eval $(host-cmake-package))
