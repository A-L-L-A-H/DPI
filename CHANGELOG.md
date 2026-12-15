# Changelog

## [0.1.3](https://github.com/A-L-L-A-H/DPI/compare/v0.1.2...v0.1.3) (2026-12-15)


### Bug Fixes

* **release:** let the merge step outlive its own CI wait ([b68c509](https://github.com/A-L-L-A-H/DPI/commit/b68c5090a92bec10e0e4f8a0c510797beafe5ba8))
* **release:** merge the release PR with the PAT so the tag is cut ([4d77abf](https://github.com/A-L-L-A-H/DPI/commit/4d77abf97b756243e18fe4ae27a38c2884fa6d7b))


### Miscellaneous Chores

* **sync:** merge main into dev ([7b48077](https://github.com/A-L-L-A-H/DPI/commit/7b48077d6338d1457eac89ca0481859ecbfa45e7))

## [0.1.2](https://github.com/A-L-L-A-H/DPI/compare/v0.1.1...v0.1.2) (2026-12-14)


### Bug Fixes

* **ci:** do not run the heavy jobs twice for one commit ([54cbe7f](https://github.com/A-L-L-A-H/DPI/commit/54cbe7ffa3bc52e9b422bbce54055ca84e106613))
* **ci:** keep polling past a skipped check and let a success win over a cancel ([0f84353](https://github.com/A-L-L-A-H/DPI/commit/0f843533ab461a3f45b846f42aafe9d00bedc734))
* **ci:** keep push and pull_request runs in separate concurrency groups ([178065e](https://github.com/A-L-L-A-H/DPI/commit/178065ee849d79e3c8d5612aae8cf62184900ec9))
* **ci:** stand the whole workflow down for a push-verified pull request ([bb45331](https://github.com/A-L-L-A-H/DPI/commit/bb4533182e2c38d983c242a24e20c865b0398fa7))
* **ci:** use PAT for release PR merge and drop invalid permission key ([82d170c](https://github.com/A-L-L-A-H/DPI/commit/82d170c0addd3ada5bd03cb832b8473014c2e20d))
* **promote:** add job-level secrets permission for PAT_TOKEN ([0fa217d](https://github.com/A-L-L-A-H/DPI/commit/0fa217d1d5fa8164fe8358e9074b4c6c43ec7ea2))
* **promote:** drop invalid secrets permission key ([bd57711](https://github.com/A-L-L-A-H/DPI/commit/bd57711db483618a0fb58c8affa8bd7870e4c017))
* **promote:** remove workflow-level secrets permission ([a01493f](https://github.com/A-L-L-A-H/DPI/commit/a01493f1935c169676987e9262f0a61b0f90e00d))
* **promote:** use PAT for PR creation to trigger CI dispatch ([5226eb9](https://github.com/A-L-L-A-H/DPI/commit/5226eb941c477826915cc32ae27c8066c02f4f5f))
* **release:** open the release PR with a PAT so CI dispatches ([ede3ae0](https://github.com/A-L-L-A-H/DPI/commit/ede3ae04d018dd7476281efb7ca97bb843d73854))


### Documentation

* store the README as UTF-8 so GitHub renders it ([2929def](https://github.com/A-L-L-A-H/DPI/commit/2929defd1bfa4a029c3533104b6f05bc8b6c7fe2))


### Miscellaneous Chores

* **contract:** track repo contract for workspace governance ([cf155bd](https://github.com/A-L-L-A-H/DPI/commit/cf155bd8d1832d70f62969a5dc0e1e9dae143f1c))

## [0.1.1](https://github.com/A-L-L-A-H/DPI/compare/v0.1.0...v0.1.1) (2026-12-14)


### Features

* added extended detection metrics ([5ccd0b6](https://github.com/A-L-L-A-H/DPI/commit/5ccd0b6297180f5fc7e3976cce680be5a09b1908))
* **blocklists:** auto-fetch FireHOL feeds, cache, add reload endpoint; remove sample usage ([95f525f](https://github.com/A-L-L-A-H/DPI/commit/95f525f239b7b116581a3c2e405e676b4d25c7c8))
* dst IP detection + dual RTBH src+dst ([35e88d6](https://github.com/A-L-L-A-H/DPI/commit/35e88d6fe9d15a9fa604157e72b73b38dec55e97))
* **stats:** include threat aggregation in /api/v1/stats ([34e58a8](https://github.com/A-L-L-A-H/DPI/commit/34e58a89d50144c1c24ffd87133a02a7f636c7c9))
* unified Go DPI control plane with Cyber War Map ([da97f12](https://github.com/A-L-L-A-H/DPI/commit/da97f12c501328e0abc45a9413de975e4c106583))


### Bug Fixes

* **ci:** add release-await-ci script for promotion wait step ([9296ce3](https://github.com/A-L-L-A-H/DPI/commit/9296ce35c57edb17fd69e4597566ebe405939f5e))
* **ci:** let ci-gate accept skipped jobs and release from main ([f9eb096](https://github.com/A-L-L-A-H/DPI/commit/f9eb0966be7ee5a786947532c8ce873f22fe5923))
* **ci:** pass frontend dist artifact to syslog verify job ([57b2dec](https://github.com/A-L-L-A-H/DPI/commit/57b2dec7e375fda846f6d8e307bd1faaf6e5b224))
* **ci:** use correct go-version-file path for each module ([821e9b9](https://github.com/A-L-L-A-H/DPI/commit/821e9b9ed38985cb894604813463c1079d54f184))
* harden engines and enrich unified dashboard analytics ([70cde69](https://github.com/A-L-L-A-H/DPI/commit/70cde69809bb35204dad4c806d3e3281d5db20cb))


### Miscellaneous Chores

* **ci:** add repo-strict CI/CD template for DPI ([793fb80](https://github.com/A-L-L-A-H/DPI/commit/793fb80095c43c8d8eae6e26f54f98bb85eb8917))
