SHELL := /usr/bin/bash
include config/build.env

.PHONY: check model offline-repo smoke-offline-repo profile iso smoke smoke-bios smoke-uefi smoke-install-uefi clean

check:
	bash -n scripts/*.sh tests/e2e/installed-ready archiso/overlay/usr/bin/* archiso/overlay/usr/local/lib/aios/*
	python3 -m py_compile tests/e2e/install-from-live.py
	python3 -m unittest discover -s tests -v
	AIOS_INSTALLER_OPTIONS=$(CURDIR)/config/installer-options.json python3 src/installer/aios_setup.py --self-test

model:
	scripts/fetch-model.sh

offline-repo:
	docker run --rm -e AIOS_ARCHIVE_DATE=$(AIOS_ARCHIVE_DATE) -e SOURCE_DATE_EPOCH=$(AIOS_SOURCE_DATE_EPOCH) -v $(CURDIR):/work -v $(CURDIR)/cache/pacman:/var/cache/pacman/pkg -w /work $(AIOS_BUILDER_IMAGE) bash -lc 'printf "Server = https://archive.archlinux.org/repos/%s/\$$repo/os/\$$arch\n" "$${AIOS_ARCHIVE_DATE}" > /etc/pacman.d/mirrorlist && pacman -Syyuu --noconfirm --needed archiso >/dev/null && test "$$(pacman -Q archiso)" = "archiso $(AIOS_ARCHISO_VERSION)" && scripts/build-offline-repo.sh'

smoke-offline-repo:
	scripts/smoke-offline-repo.sh

profile:
	docker run --rm -e AIOS_ARCHIVE_DATE=$(AIOS_ARCHIVE_DATE) -e AIOS_ARCHISO_VERSION=$(AIOS_ARCHISO_VERSION) -e SOURCE_DATE_EPOCH=$(AIOS_SOURCE_DATE_EPOCH) -v $(CURDIR):/work -v $(CURDIR)/cache/pacman:/var/cache/pacman/pkg -w /work $(AIOS_BUILDER_IMAGE) bash -lc 'printf "Server = https://archive.archlinux.org/repos/%s/\$$repo/os/\$$arch\n" "$${AIOS_ARCHIVE_DATE}" > /etc/pacman.d/mirrorlist && pacman -Syyuu --noconfirm --needed archiso >/dev/null && test "$$(pacman -Q archiso)" = "archiso $${AIOS_ARCHISO_VERSION}" && scripts/prepare-profile.sh'

iso:
	scripts/build-iso.sh

smoke: smoke-bios smoke-uefi

smoke-bios:
	scripts/smoke-iso.sh bios

smoke-uefi:
	scripts/smoke-iso.sh uefi

smoke-install-uefi:
	scripts/smoke-install-uefi.sh

clean:
	rm -rf build out artifacts
