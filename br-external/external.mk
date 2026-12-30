# No embedded chat UI (we serve our own page) and no download of a prebuilt one at build time.
LLAMA_CPP_CONF_OPTS += -DLLAMA_BUILD_UI=OFF -DLLAMA_USE_PREBUILT_UI=OFF -DLLAMA_BUILD_APP=OFF \
	-DLLAMA_BUILD_IS_DEV=OFF -DLLAMA_CONNECT=OFF -DGGML_RPC=OFF

# Qt 6.11 keeps the Wayland client platform plugin and the scanner tool in qtbase, and Buildroot does
# not enable them there. The order-only rule is needed because dependencies are read before this file.
QT6BASE_CONF_OPTS += -DFEATURE_wayland=ON -DFEATURE_wayland_client=ON -DFEATURE_wayland_server=ON \
	-DFEATURE_wayland_egl=OFF -DFEATURE_xkbcommon=ON
HOST_QT6BASE_CONF_OPTS += -DFEATURE_qtwaylandscanner=ON
$(QT6BASE_TARGET_CONFIGURE): | wayland libxkbcommon
$(HOST_QT6BASE_TARGET_CONFIGURE): | host-wayland

include $(sort $(wildcard $(BR2_EXTERNAL_VAULTOS_PATH)/package/*/*.mk))
