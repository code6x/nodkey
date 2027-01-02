# Changelog

## [0.19.0](https://github.com/code6x/sealtap/compare/v0.18.0...v0.19.0) (2027-01-02)


### ⚠ BREAKING CHANGES

* **client:** a token file below a directory that group or others can write to is refused with exit code 64. To repair it: chmod go-w DIRECTORY. See docs/updating.md.

### Bug Fixes

* **client:** refuse a token file that another user could replace, and keep a new agent socket ([#410](https://github.com/code6x/sealtap/issues/410)) ([ba9bcf9](https://github.com/code6x/sealtap/commit/ba9bcf97d64a4a3082808264297af7efdbc22c04))
* **setup:** the firewall check knows the broker of the service, and its advice stops no working broker ([#412](https://github.com/code6x/sealtap/issues/412)) ([8ed0c71](https://github.com/code6x/sealtap/commit/8ed0c71063de10c94f40630a45fbe1b7dbf03f17))


### Documentation

* the macOS client needs macOS 13 or newer ([#415](https://github.com/code6x/sealtap/issues/415)) ([7e924be](https://github.com/code6x/sealtap/commit/7e924beeef034aa3693f75db41cd75221dacbc0f))

## [0.18.0](https://github.com/code6x/sealtap/compare/v0.17.0...v0.18.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* the client says if a request was denied or not approved in time ([#403](https://github.com/code6x/sealtap/issues/403))

### Features

* the client says if a request was denied or not approved in time ([#403](https://github.com/code6x/sealtap/issues/403)) ([53ebcc4](https://github.com/code6x/sealtap/commit/53ebcc4f78aae06bccf246af8158ea627c2e3109))

## [0.17.0](https://github.com/code6x/sealtap/compare/v0.16.0...v0.17.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* **ssh:** sealtap ssh-agent gives a signature only when it sees that the program that asked is still connected, now also with --grant-token ([#373](https://github.com/code6x/sealtap/issues/373))

### Features

* **install:** install.sh and the releases have the client for macOS ([#374](https://github.com/code6x/sealtap/issues/374)) ([0b71234](https://github.com/code6x/sealtap/commit/0b712344e6bfe2515af8113354bed1daba132498))
* **ssh:** sealtap ssh-agent works on macOS ([#373](https://github.com/code6x/sealtap/issues/373)) ([50f33c6](https://github.com/code6x/sealtap/commit/50f33c6a071cb074d0e103ea02845a196fca0542))


### Bug Fixes

* print the help for every form of the help flag at help and audit ([#389](https://github.com/code6x/sealtap/issues/389)) ([99a725d](https://github.com/code6x/sealtap/commit/99a725d8ad883e1300927f722da5054b6d9ebf55))
* **ssh:** an agent that stops says so, also when it closed the connection first ([#392](https://github.com/code6x/sealtap/issues/392)) ([261ce0f](https://github.com/code6x/sealtap/commit/261ce0f4976735c9d27f617b58dc392397ea8db9))
* **ssh:** sealtap ssh-agent gives a signature only when it sees that the program that asked is still connected, now also with --grant-token ([#373](https://github.com/code6x/sealtap/issues/373)) ([50f33c6](https://github.com/code6x/sealtap/commit/50f33c6a071cb074d0e103ea02845a196fca0542))
* the errors about a shared folder such as /tmp, and about a client config that is not there, say the right fix ([#373](https://github.com/code6x/sealtap/issues/373)) ([50f33c6](https://github.com/code6x/sealtap/commit/50f33c6a071cb074d0e103ea02845a196fca0542))


### Documentation

* the commands that root runs read no settings of another user ([#391](https://github.com/code6x/sealtap/issues/391)) ([1b639dc](https://github.com/code6x/sealtap/commit/1b639dc149d371550af5e3ff85296a83c32e1a22))
* **updating:** the changes of 0.17.0 for programs that use sealtap ssh-agent on Linux ([#398](https://github.com/code6x/sealtap/issues/398)) ([1fced22](https://github.com/code6x/sealtap/commit/1fced22b55637d0766f1d1ab6910fc60f9bf79d4))

## [0.16.0](https://github.com/code6x/sealtap/compare/v0.15.1...v0.16.0) (2026-12-29)


### ⚠ BREAKING CHANGES

* nodkey has the new name sealtap ([#385](https://github.com/code6x/sealtap/issues/385))

### Features

* nodkey has the new name sealtap ([#385](https://github.com/code6x/sealtap/issues/385)) ([714bc05](https://github.com/code6x/sealtap/commit/714bc05fa3b096f557816ef5e0ec0843b08f7053))

## [0.15.1](https://github.com/code6x/nodkey/compare/v0.15.0...v0.15.1) (2026-12-29)


### Bug Fixes

* **grants:** the times of a grant are in the time zone of the broker ([#382](https://github.com/code6x/nodkey/issues/382)) ([08b2e6c](https://github.com/code6x/nodkey/commit/08b2e6cb49e82b18e1fe6f4a5468c670d41c1d49))
* nodkey says that it has the new name sealtap when it meets the moved repository ([#381](https://github.com/code6x/nodkey/issues/381)) ([7a8fd7e](https://github.com/code6x/nodkey/commit/7a8fd7e300b69832e31d9a6b6ed3afbc8976df01))

## [0.15.0](https://github.com/code6x/nodkey/compare/v0.14.0...v0.15.0) (2026-12-29)


### ⚠ BREAKING CHANGES

* **broker:** refuse variable names whose value programs on macOS print ([#371](https://github.com/code6x/nodkey/issues/371))
* a restart ends a grant whose names mean something else now ([#326](https://github.com/code6x/nodkey/issues/326))
* **config:** config-diff says all that changes in three of its lines ([#327](https://github.com/code6x/nodkey/issues/327))
* only a grant that started opens again after a restart ([#317](https://github.com/code6x/nodkey/issues/317))
* a revoke that is not in the audit log does not come back after a restart ([#315](https://github.com/code6x/nodkey/issues/315))
* an opt-in setting so a commit can add or remove approvers ([#301](https://github.com/code6x/nodkey/issues/301))

### Features

* an opt-in setting so a commit can add or remove approvers ([#301](https://github.com/code6x/nodkey/issues/301)) ([e914a00](https://github.com/code6x/nodkey/commit/e914a000ed9ad05c757aa594a5f85d624b346fc1))
* **broker:** refuse variable names whose value programs on macOS print ([#371](https://github.com/code6x/nodkey/issues/371)) ([352a753](https://github.com/code6x/nodkey/commit/352a7530376ff2fe82003aefea27562adab17f4c))
* **contrib:** nodkey-seal puts a secret into an age or sops file ([#337](https://github.com/code6x/nodkey/issues/337)) ([d9a8c0f](https://github.com/code6x/nodkey/commit/d9a8c0fee4644b13b8b3e5cc52a9cb6f16a59ccd))
* mark requests for strong keys ([#331](https://github.com/code6x/nodkey/issues/331)) ([cad6965](https://github.com/code6x/nodkey/commit/cad6965b7b39458dad18e14c4e24b3cf9277ece6))
* pair a new client with a one-time code ([#346](https://github.com/code6x/nodkey/issues/346)) ([ae21a6c](https://github.com/code6x/nodkey/commit/ae21a6c10f3e73c18ea0712c7d16459bf9c2c971))
* **pullgate:** set up a new host where nodkey is not installed yet ([#321](https://github.com/code6x/nodkey/issues/321)) ([6e569bf](https://github.com/code6x/nodkey/commit/6e569bf951b4ad4b9c758fc110f97d4d271e0b98)), closes [#254](https://github.com/code6x/nodkey/issues/254)
* **run:** --secret-file gives the command a secret as a private file in memory ([#344](https://github.com/code6x/nodkey/issues/344)) ([2fa1de7](https://github.com/code6x/nodkey/commit/2fa1de77485e0f8da1272218edf4da5ce6e46d7a)), closes [#32](https://github.com/code6x/nodkey/issues/32)
* **run:** nodkey run, keygen, pair and preapprove work on macOS ([#372](https://github.com/code6x/nodkey/issues/372)) ([c0c3a87](https://github.com/code6x/nodkey/commit/c0c3a87ce2c06014b48e811cb8c1aceb9bf5dfec))
* **setup:** nodkey setup broker --check says which steps are done ([#333](https://github.com/code6x/nodkey/issues/333)) ([aaa7aea](https://github.com/code6x/nodkey/commit/aaa7aeae9a4c98f6b1817bb5c8ac80308593787b))
* **setup:** nodkey setup broker finds the approver and writes the first config ([#336](https://github.com/code6x/nodkey/issues/336)) ([4a3170f](https://github.com/code6x/nodkey/commit/4a3170f4bfb673571aaf8366fca5ffede3fc6361))
* **setup:** nodkey setup broker installs bws and asks for its token ([#335](https://github.com/code6x/nodkey/issues/335)) ([9d73dab](https://github.com/code6x/nodkey/commit/9d73dab9942ce547442835bd85428483abf91d86))
* **setup:** nodkey setup broker makes the user, the TLS key and the unit ([#334](https://github.com/code6x/nodkey/issues/334)) ([3fc93f9](https://github.com/code6x/nodkey/commit/3fc93f9faaa1acdffa3a3b25d86f358b8a7b872f))
* **setup:** nodkey setup broker offers firewall rules for the broker port ([#365](https://github.com/code6x/nodkey/issues/365)) ([b183c3e](https://github.com/code6x/nodkey/commit/b183c3ee1479d83e7d3592f416abbec63ac315f8))
* **setup:** nodkey setup key NAME makes an SSH key of the broker ([#363](https://github.com/code6x/nodkey/issues/363)) ([c99997c](https://github.com/code6x/nodkey/commit/c99997cac86ee0fed118623b6e16d463ec3fc52f))
* **store:** the sops and command stores ([#345](https://github.com/code6x/nodkey/issues/345)) ([2674fbe](https://github.com/code6x/nodkey/commit/2674fbe3878021e658b4bf75724c2361dce0168f)), closes [#26](https://github.com/code6x/nodkey/issues/26)
* **telegram:** /pause stops the broker from the phone until /resume ([#330](https://github.com/code6x/nodkey/issues/330)) ([dd5f9eb](https://github.com/code6x/nodkey/commit/dd5f9ebc773533ffb478a5b88c5ac2af0b549381)), closes [#27](https://github.com/code6x/nodkey/issues/27)
* **telegram:** SSH logins with one key that arrive together can share one message ([#342](https://github.com/code6x/nodkey/issues/342)) ([743a2bf](https://github.com/code6x/nodkey/commit/743a2bf01d0888e82be02e052033691ce7945154))


### Bug Fixes

* a paused broker pairs no new client, and a pause ends an open pairing ([#352](https://github.com/code6x/nodkey/issues/352)) ([597172f](https://github.com/code6x/nodkey/commit/597172f80f1fc138aba26e31952ecadc76f75e43)), closes [#348](https://github.com/code6x/nodkey/issues/348)
* a restart ends a grant whose names mean something else now ([#326](https://github.com/code6x/nodkey/issues/326)) ([2e41b55](https://github.com/code6x/nodkey/commit/2e41b55e8c0a26afa36d4b86ba5bb583d0c2a236))
* a revoke that is not in the audit log does not come back after a restart ([#315](https://github.com/code6x/nodkey/issues/315)) ([d5d5e5c](https://github.com/code6x/nodkey/commit/d5d5e5c1f8721e2fbd581b1655198f4762aac4ae))
* a standing grant can be renewed from the phone on its last days ([#361](https://github.com/code6x/nodkey/issues/361)) ([b36efed](https://github.com/code6x/nodkey/commit/b36efed24c454d53cbc0e245be5507a31d21305d))
* **broker:** write the status file before the ready line ([#308](https://github.com/code6x/nodkey/issues/308)) ([bc40e5a](https://github.com/code6x/nodkey/commit/bc40e5ab124a182ef493bbdbed141d9cfc140c58)), closes [#261](https://github.com/code6x/nodkey/issues/261)
* **config:** config-diff marks an unknown field of the approver list ([#306](https://github.com/code6x/nodkey/issues/306)) ([4fb50a8](https://github.com/code6x/nodkey/commit/4fb50a83da97de8190779be8c5c9c922122665bc)), closes [#298](https://github.com/code6x/nodkey/issues/298)
* **config:** config-diff says all that changes in three of its lines ([#327](https://github.com/code6x/nodkey/issues/327)) ([fa9a5b7](https://github.com/code6x/nodkey/commit/fa9a5b75e98042f7b0a876dcc35211dc0705a633))
* **contrib:** the note of the approvers names its commit ([#341](https://github.com/code6x/nodkey/issues/341)) ([5a002ed](https://github.com/code6x/nodkey/commit/5a002edbe4f2ee644e4c0d66bb7e753993edf30d))
* count a use, and keep the Revoke button, as before a restart ([#324](https://github.com/code6x/nodkey/issues/324)) ([d4ca800](https://github.com/code6x/nodkey/commit/d4ca800f0a1d2e1fe8e2e5232b28717155ca0d40))
* only a grant that started opens again after a restart ([#317](https://github.com/code6x/nodkey/issues/317)) ([07d3517](https://github.com/code6x/nodkey/commit/07d35176c77044ae9cb4f6aac8ab742603499293))
* **pullgate:** a rollback brings back a store that the failed commit removed ([#322](https://github.com/code6x/nodkey/issues/322)) ([99d71be](https://github.com/code6x/nodkey/commit/99d71befd13d04fc753b7d46a4361fee64fc60ac))
* **pullgate:** a takeover says which grants end ([#328](https://github.com/code6x/nodkey/issues/328)) ([45b9cf3](https://github.com/code6x/nodkey/commit/45b9cf310d8732c1f026c203d5916fe946690296))
* **pullgate:** ask the broker's own check whether a change needs a restart ([#305](https://github.com/code6x/nodkey/issues/305)) ([84d276f](https://github.com/code6x/nodkey/commit/84d276f6196524abb3e62a67ef71aa5db1f1bfe2)), closes [#297](https://github.com/code6x/nodkey/issues/297)
* **pullgate:** the question names the SSH keys that an Apply drops from the unit ([#323](https://github.com/code6x/nodkey/issues/323)) ([7168fae](https://github.com/code6x/nodkey/commit/7168fae037e712c597e941ff0ddba86f8f8c3d80))
* read the audit log right after a crash and after a grants_reset ([#307](https://github.com/code6x/nodkey/issues/307)) ([3a6d167](https://github.com/code6x/nodkey/commit/3a6d1675996d19847fe6d4107cb4ffe0e27e9a6b))
* **setup:** a setup right after a killed one waits for its lock and its useradd ([#350](https://github.com/code6x/nodkey/issues/350)) ([1b75911](https://github.com/code6x/nodkey/commit/1b75911ebba69ed9ad8df50eb1e71ca46d3f5b0f)), closes [#343](https://github.com/code6x/nodkey/issues/343)
* **setup:** the broker waits for its firewall rules at boot, and the setup says when the port is open ([#366](https://github.com/code6x/nodkey/issues/366)) ([ef84cec](https://github.com/code6x/nodkey/commit/ef84cec7d8d6d40c4a854cfde48b631f1e0d7be9))
* **setup:** the firewall check sees when the running broker still uses the old config ([#368](https://github.com/code6x/nodkey/issues/368)) ([39015af](https://github.com/code6x/nodkey/commit/39015afb0113dbddfa993597821f1857a03a1769))
* **ssh:** logins from the shell of an agent share one message ([#362](https://github.com/code6x/nodkey/issues/362)) ([76a841b](https://github.com/code6x/nodkey/commit/76a841b8b69d6c96c8091deb1120d1ba1efbb06b))
* **telegram:** a used Resume or Revoke all button goes away, and an old message gives no false alert ([#357](https://github.com/code6x/nodkey/issues/357)) ([2e84a4f](https://github.com/code6x/nodkey/commit/2e84a4f7898ef5c94dc608094896eb1e3e9b8e52))
* **try:** find a private directory when XDG_RUNTIME_DIR is not set ([#316](https://github.com/code6x/nodkey/issues/316)) ([5ecb4df](https://github.com/code6x/nodkey/commit/5ecb4df6edd675d5fc33d5db8e81abfbe2b4ee6d))


### Documentation

* add a license box to the pull request form ([#380](https://github.com/code6x/nodkey/issues/380)) ([382ac5a](https://github.com/code6x/nodkey/commit/382ac5aa96544d7e8ccb4e1f4880a29610d1c2ba))
* AGENTS.md and the reviewer know secret files, pairing and the pause ([#349](https://github.com/code6x/nodkey/issues/349)) ([03f3af1](https://github.com/code6x/nodkey/commit/03f3af1db374eb9e82af2f8b5bd1da48ff14317a)), closes [#332](https://github.com/code6x/nodkey/issues/332)
* AGENTS.md knows nodkey setup key and the firewall unit ([#364](https://github.com/code6x/nodkey/issues/364)) ([c51b776](https://github.com/code6x/nodkey/commit/c51b7763eb911a5e40b0a7f82de6b74449123904))
* say how this project is made, and not to run the tests as root ([#319](https://github.com/code6x/nodkey/issues/319)) ([0eab669](https://github.com/code6x/nodkey/commit/0eab6692b218fc432a174b6ce43973d64e1a6306))
* the plan for the client on macOS ([#369](https://github.com/code6x/nodkey/issues/369)) ([5c07ccc](https://github.com/code6x/nodkey/commit/5c07ccc276d135815e246803b015e1f087bbafc2))
* the setup guide explains /pause, /resume, strong keys and merged SSH logins ([#353](https://github.com/code6x/nodkey/issues/353)) ([97c7cde](https://github.com/code6x/nodkey/commit/97c7cde20587f24fd6c10cdc17f110600d6d7977))
* the update guide names the pull requests of 0.15.0 ([#355](https://github.com/code6x/nodkey/issues/355)) ([e1d3459](https://github.com/code6x/nodkey/commit/e1d3459bd62df0c16cb2d34baaeea21fd7414a1c))
* **updating:** the section about variable names names [#371](https://github.com/code6x/nodkey/issues/371) ([#376](https://github.com/code6x/nodkey/issues/376)) ([fcfe5ab](https://github.com/code6x/nodkey/commit/fcfe5ab87c8400a37a62aab1b38507303cce230b))

## [0.14.0](https://github.com/code6x/nodkey/compare/v0.13.0...v0.14.0) (2026-12-23)


### ⚠ BREAKING CHANGES

* standing and scheduled grants survive a broker restart ([#232](https://github.com/code6x/nodkey/issues/232))

### Security

* the pullgate recipe applies only the config changes that it knows ([#296](https://github.com/code6x/nodkey/issues/296)) ([7f54b4d](https://github.com/code6x/nodkey/commit/7f54b4d9dc681172a34c3650c08e32924d52cf17))


### Features

* a reload and a config commit can change timeout and ssh_timeout ([#299](https://github.com/code6x/nodkey/issues/299)) ([4186977](https://github.com/code6x/nodkey/commit/4186977e8acd114d40fec8257646f071ca60bcce))
* standing and scheduled grants survive a broker restart ([#232](https://github.com/code6x/nodkey/issues/232)) ([1cb5335](https://github.com/code6x/nodkey/commit/1cb5335be987d057aa9b584e910f1c21cdbf5324))
* the pullgate recipe takes over a broker host that runs an older nodkey ([#277](https://github.com/code6x/nodkey/issues/277)) ([ea9dbc3](https://github.com/code6x/nodkey/commit/ea9dbc3e785e78c6727e6e67f9b28e25c2498c98)), closes [#256](https://github.com/code6x/nodkey/issues/256)


### Bug Fixes

* preserve standing renewals across broker restarts ([#291](https://github.com/code6x/nodkey/issues/291)) ([fa2ad31](https://github.com/code6x/nodkey/commit/fa2ad31f14b3f83007e979d752b3b97d3b279e3c)), closes [#285](https://github.com/code6x/nodkey/issues/285)
* restore the first broker config after a failed health check ([#290](https://github.com/code6x/nodkey/issues/290)) ([47ae5aa](https://github.com/code6x/nodkey/commit/47ae5aa0ae645299b6df26c7fc32896d792b60f0)), closes [#284](https://github.com/code6x/nodkey/issues/284)
* **store:** keep the 1Password client alive through item reads ([#288](https://github.com/code6x/nodkey/issues/288)) ([d16d44c](https://github.com/code6x/nodkey/commit/d16d44cd7fc537790b514142c97d187c83fd4575)), closes [#282](https://github.com/code6x/nodkey/issues/282)
* **telegram:** fit multipart decisions in the final edit ([#294](https://github.com/code6x/nodkey/issues/294)) ([ed97511](https://github.com/code6x/nodkey/commit/ed97511787b1bd6d61b9e662e2b6cc827484114f)), closes [#287](https://github.com/code6x/nodkey/issues/287)
* **telegram:** recover when update IDs restart after a quiet week ([#289](https://github.com/code6x/nodkey/issues/289)) ([800e08e](https://github.com/code6x/nodkey/commit/800e08e64589b471363a74311c3143d0b6a10fff)), closes [#283](https://github.com/code6x/nodkey/issues/283)
* **telegram:** show the standing grant scope after Renew ([#293](https://github.com/code6x/nodkey/issues/293)) ([8f21f7e](https://github.com/code6x/nodkey/commit/8f21f7e4b5bc769a33cf7be16a4e6dfa627eb168))

## [0.13.0](https://github.com/code6x/nodkey/compare/v0.12.0...v0.13.0) (2026-12-18)


### Features

* [access.*] blocks: machines and a tap rule that many secrets share ([#271](https://github.com/code6x/nodkey/issues/271)) ([c7a30b9](https://github.com/code6x/nodkey/commit/c7a30b9c20cb785daef18947e6f2aea0aec8218c))
* a group chat for the requests of an [access.*] block (request_chat_id) ([#274](https://github.com/code6x/nodkey/issues/274)) ([2fbc442](https://github.com/code6x/nodkey/commit/2fbc442e1a905a2efe5b222ddaba0e1e790fbde1))
* approvers on an [access.*] block, and a request split in parts by approvers ([#273](https://github.com/code6x/nodkey/issues/273)) ([1cc78b4](https://github.com/code6x/nodkey/commit/1cc78b463bca6035a46a82c6a3c735556604d8ae))
* N of M approvals on an [access.*] block (required_approvals) ([#275](https://github.com/code6x/nodkey/issues/275)) ([acd7656](https://github.com/code6x/nodkey/commit/acd76563daf4e52f8ab810f584bd4f8a97545e3b))
* the credentials and MemoryMax of the broker unit as data of the Ansible role ([#276](https://github.com/code6x/nodkey/issues/276)) ([bb58249](https://github.com/code6x/nodkey/commit/bb58249a10090cd272aa9e6adf3561f7a1e7901f))

## [0.12.0](https://github.com/code6x/nodkey/compare/v0.11.0...v0.12.0) (2026-12-10)


### Features

* pullgate recipe: broker credentials from age-encrypted files in the config repo ([#258](https://github.com/code6x/nodkey/issues/258)) ([871cac2](https://github.com/code6x/nodkey/commit/871cac2ff95314d4ac415c8b0bf5619a40f5e161))

## [0.11.0](https://github.com/code6x/nodkey/compare/v0.10.0...v0.11.0) (2026-12-08)


### ⚠ BREAKING CHANGES

* choose the client config with --config or NODKEY_CONFIG ([#251](https://github.com/code6x/nodkey/issues/251))
* reject credential paths outside the credentials directory ([#242](https://github.com/code6x/nodkey/issues/242))

### Features

* choose the client config with --config or NODKEY_CONFIG ([#251](https://github.com/code6x/nodkey/issues/251)) ([b431066](https://github.com/code6x/nodkey/commit/b4310664c3afbaa952c9d8fe378256f2d2ef0f47)), closes [#250](https://github.com/code6x/nodkey/issues/250)
* more than one Telegram approver on one broker ([#252](https://github.com/code6x/nodkey/issues/252)) ([e4bec79](https://github.com/code6x/nodkey/commit/e4bec79a2bc914e1c2fdfaac4931cf0fb27b615b)), closes [#249](https://github.com/code6x/nodkey/issues/249)
* standing grants for SSH keys ([#128](https://github.com/code6x/nodkey/issues/128)) ([#236](https://github.com/code6x/nodkey/issues/236)) ([3c336b0](https://github.com/code6x/nodkey/commit/3c336b07d4663a11a91647cd7bfdb4e95ddef4e0))


### Bug Fixes

* reject credential paths outside the credentials directory ([#242](https://github.com/code6x/nodkey/issues/242)) ([a6ba976](https://github.com/code6x/nodkey/commit/a6ba976079361ac7bf8f561355ecbab9e420172a))


### Documentation

* Codex form of the security-reviewer agent as a thin skill ([#245](https://github.com/code6x/nodkey/issues/245)) ([c1cfbd5](https://github.com/code6x/nodkey/commit/c1cfbd5bfe55f1509d425b1d438e4e12bec67b7c))
* name [#251](https://github.com/code6x/nodkey/issues/251) and [#242](https://github.com/code6x/nodkey/issues/242) in the update notes for 0.10.0 ([#253](https://github.com/code6x/nodkey/issues/253)) ([dd28014](https://github.com/code6x/nodkey/commit/dd2801461288f0ae21f205af931a15ba86c0f98c))
* record the cause of the flaky login timer test ([#244](https://github.com/code6x/nodkey/issues/244)) ([88d1169](https://github.com/code6x/nodkey/commit/88d11693a5ec9f3f75a695d647cecb269a308154))
* say what the fake 1Password tests do not prove ([#233](https://github.com/code6x/nodkey/issues/233)) ([998026b](https://github.com/code6x/nodkey/commit/998026b03f718943dc809a601b1b0576652989e6))
* say what the fake Infisical tests do not prove ([#235](https://github.com/code6x/nodkey/issues/235)) ([190f57d](https://github.com/code6x/nodkey/commit/190f57d28d67e6b8b21a453944d2a9c2eeeb1aba))

## [0.10.0](https://github.com/code6x/nodkey/compare/v0.9.0...v0.10.0) (2026-11-26)


### Features

* **pullgate:** ship the host instance in the pullgate recipe, set up with one pullgate bootstrap --recipe ([#230](https://github.com/code6x/nodkey/issues/230)) ([95cfc17](https://github.com/code6x/nodkey/commit/95cfc17ddd823483307165a6f21e81c9d62b2a81))

## [0.9.0](https://github.com/code6x/nodkey/compare/v0.8.0...v0.9.0) (2026-11-22)


### ⚠ BREAKING CHANGES

* **broker:** ask a project secret by its ID (PROJECT/ID) ([#226](https://github.com/code6x/nodkey/issues/226))

### Features

* **ansible:** make missing broker SSH keys on the broker host ([#228](https://github.com/code6x/nodkey/issues/228)) ([3967bb8](https://github.com/code6x/nodkey/commit/3967bb8d78f853c8a59458a6c2f6551b98aac57c)), closes [#206](https://github.com/code6x/nodkey/issues/206)
* **broker:** ask a project secret by its ID (PROJECT/ID) ([#226](https://github.com/code6x/nodkey/issues/226)) ([8846250](https://github.com/code6x/nodkey/commit/884625086f8688fd0c1e28f19f7c8c20bf5be1aa)), closes [#225](https://github.com/code6x/nodkey/issues/225)

## [0.8.0](https://github.com/code6x/nodkey/compare/v0.7.0...v0.8.0) (2026-11-19)


### ⚠ BREAKING CHANGES

* **contract:** stop the trial broker with SIGTERM alone ([#218](https://github.com/code6x/nodkey/issues/218))

### Features

* an Ansible role that installs nodkey from a checked release ([#213](https://github.com/code6x/nodkey/issues/213)) ([f9e53c7](https://github.com/code6x/nodkey/commit/f9e53c769037f9c2180ad20b5c01de7e8db8f3a5)), closes [#193](https://github.com/code6x/nodkey/issues/193)
* **run:** hand out a TOTP code to a command with --totp ([#223](https://github.com/code6x/nodkey/issues/223)) ([bf0d37d](https://github.com/code6x/nodkey/commit/bf0d37da52cebb38b521550915f128939a965fda))


### Bug Fixes

* **broker:** clear the login of a pre-approval before the answer ([#219](https://github.com/code6x/nodkey/issues/219)) ([4175660](https://github.com/code6x/nodkey/commit/417566085cafb392fb15f015fdacbc8099721672)), closes [#205](https://github.com/code6x/nodkey/issues/205) [#210](https://github.com/code6x/nodkey/issues/210)
* **broker:** write one denied entry when a reload denies a login ([#222](https://github.com/code6x/nodkey/issues/222)) ([5ee093c](https://github.com/code6x/nodkey/commit/5ee093cb6ba6e6deed5cc7ac877f3f98a966215c)), closes [#220](https://github.com/code6x/nodkey/issues/220)


### Documentation

* complete GitHub's community standards ([#166](https://github.com/code6x/nodkey/issues/166)) ([8ebe354](https://github.com/code6x/nodkey/commit/8ebe35451e60b4cb12f593e210f1b1c1656e4036)), closes [#97](https://github.com/code6x/nodkey/issues/97)


### Tests

* **contract:** stop the trial broker with SIGTERM alone ([#218](https://github.com/code6x/nodkey/issues/218)) ([a2fac55](https://github.com/code6x/nodkey/commit/a2fac550f19a1a2fa6ec776640e92398ac659525)), closes [#214](https://github.com/code6x/nodkey/issues/214)

## [0.7.0](https://github.com/code6x/nodkey/compare/v0.6.0...v0.7.0) (2026-11-17)


### Features

* a pullgate recipe in contrib/pullgate, to change the broker config from git ([#204](https://github.com/code6x/nodkey/issues/204)) ([22f8965](https://github.com/code6x/nodkey/commit/22f896596d34bf67269dfd1b951113703aeff0b2)), closes [#102](https://github.com/code6x/nodkey/issues/102)
* config-diff names the store item of each secret, and marks a changed item with ⚠ ([#203](https://github.com/code6x/nodkey/issues/203)) ([c1204ca](https://github.com/code6x/nodkey/commit/c1204ca000df4026d94b31593eefc4bbafb34f36)), closes [#196](https://github.com/code6x/nodkey/issues/196)


### Bug Fixes

* answer a pre-approved agent-browser login from memory, so a slow bw does not time it out ([#192](https://github.com/code6x/nodkey/issues/192)) ([961615b](https://github.com/code6x/nodkey/commit/961615bf1fbb41a53c3b0d67fd97cff11d82a998))


### Documentation

* note for updates from 0.5.0: keep the mask on for password commands and parent checks ([#195](https://github.com/code6x/nodkey/issues/195)) ([c5a87b9](https://github.com/code6x/nodkey/commit/c5a87b94306ca7c8f055943178f9f3c54aee7d37))

## [0.6.0](https://github.com/code6x/nodkey/compare/v0.5.0...v0.6.0) (2026-11-15)


### Features

* allow a whole Bitwarden Secrets Manager project in one config section ([#185](https://github.com/code6x/nodkey/issues/185)) ([9d6cb8a](https://github.com/code6x/nodkey/commit/9d6cb8a749b76084cfc5e5997a4f46ec75589b60))
* nodkey agent-browser-plugin, the credential plugin for agent-browser ([#104](https://github.com/code6x/nodkey/issues/104)) ([#182](https://github.com/code6x/nodkey/issues/182)) ([7858003](https://github.com/code6x/nodkey/commit/7858003d7457455c2268bec7c4f3a965d92b2b5f))
* nodkey broker check checks a config without a start ([#178](https://github.com/code6x/nodkey/issues/178)) ([0abb4a2](https://github.com/code6x/nodkey/commit/0abb4a26c25a2be8177e1be415ed76c196534388))
* nodkey broker config-diff lists config changes by meaning ([#180](https://github.com/code6x/nodkey/issues/180)) ([c6d8d6d](https://github.com/code6x/nodkey/commit/c6d8d6d7b63c625d302c14a99d96017702ed68fd))
* reload the broker config without a restart ([#175](https://github.com/code6x/nodkey/issues/175)) ([f168ce6](https://github.com/code6x/nodkey/commit/f168ce65a74c044a017255a0cd127a2065e18eaa))
* **run:** mask fetched values by default; --no-mask turns it off ([#171](https://github.com/code6x/nodkey/issues/171)) ([6e42f97](https://github.com/code6x/nodkey/commit/6e42f971b7bd5a58b51f413473a98ad39ac282c7))
* website logins from a shared Bitwarden collection ([#103](https://github.com/code6x/nodkey/issues/103)) ([#181](https://github.com/code6x/nodkey/issues/181)) ([4ebffa8](https://github.com/code6x/nodkey/commit/4ebffa84425202577dedd36977aa2026a74c35d6))

## [0.5.0](https://github.com/code6x/nodkey/compare/v0.4.0...v0.5.0) (2026-11-11)


### Features

* audit verify reports every open gap, accepts a known gap, and gives old anchors a log ID ([#168](https://github.com/code6x/nodkey/issues/168)) ([0017857](https://github.com/code6x/nodkey/commit/0017857736b3c4b013ee15e017a6eaa13bcf3415))
* **run:** --mask hides fetched values in the command's output ([#169](https://github.com/code6x/nodkey/issues/169)) ([4444bef](https://github.com/code6x/nodkey/commit/4444beffef849812b89af4bf0a57b5fabe867dd3))


### Documentation

* blank line before "Risk that remains" in T7, T28 and T35 ([#165](https://github.com/code6x/nodkey/issues/165)) ([8b556e6](https://github.com/code6x/nodkey/commit/8b556e620bb0e1c33653af35514bd39bbb729365))
* keep only key lines from ssh-keyscan in the known_hosts steps ([#163](https://github.com/code6x/nodkey/issues/163)) ([d6157d7](https://github.com/code6x/nodkey/commit/d6157d7017a5a187343b5eb8e492fe8d6c78c193))
* put shell notes on their own line, not after the command ([#164](https://github.com/code6x/nodkey/issues/164)) ([146b7f8](https://github.com/code6x/nodkey/commit/146b7f865bca85b959bb91e6677e628f5aaa5441))
* say the secret goes to the command, not to the agent ([#167](https://github.com/code6x/nodkey/issues/167)) ([6df2171](https://github.com/code6x/nodkey/commit/6df2171887eaa5ee8809f85f2771a14b041901ed))
* unpack bws and bw on disk, not in /run/nodkey-setup ([#161](https://github.com/code6x/nodkey/issues/161)) ([60202fa](https://github.com/code6x/nodkey/commit/60202fafb8e6f18957adda1298e7216f814f97b0))

## [0.4.0](https://github.com/code6x/nodkey/compare/v0.3.0...v0.4.0) (2026-11-06)


### Features

* --from is optional for a scheduled grant (default: now) ([#140](https://github.com/code6x/nodkey/issues/140)) ([1c6291e](https://github.com/code6x/nodkey/commit/1c6291e15e0f2fd46d6ce0dd564a466a09bed6ba))
* 1Password as a store (a read-only service account) ([#145](https://github.com/code6x/nodkey/issues/145)) ([ec4b728](https://github.com/code6x/nodkey/commit/ec4b728dc4c97a54ba0b9d71d2b32790cb1b20ac))
* allow lower-case letters in variable names ([#155](https://github.com/code6x/nodkey/issues/155)) ([737a599](https://github.com/code6x/nodkey/commit/737a599fcbc34cffcaef6d58df17b559bb60020a))
* approval through ntfy ([#147](https://github.com/code6x/nodkey/issues/147)) ([de53e2d](https://github.com/code6x/nodkey/commit/de53e2df995d86f219e30054407c3c83d36cde86))
* audit open line and log ID in the journal ([#157](https://github.com/code6x/nodkey/issues/157)) ([35ae28a](https://github.com/code6x/nodkey/commit/35ae28ade333bbd692df141c7b5f856c6a85e03b))
* every error says what is wrong, where, and how to fix it ([#133](https://github.com/code6x/nodkey/issues/133)) ([22e083c](https://github.com/code6x/nodkey/commit/22e083cb8a55114c66e94f00566b88f160050463))
* Infisical as a store (a read-only machine identity) ([#148](https://github.com/code6x/nodkey/issues/148)) ([5c230fd](https://github.com/code6x/nodkey/commit/5c230fd9f4747876b220a4c5768018285badec97))
* nodkey doctor, a read-only check of the setup ([#136](https://github.com/code6x/nodkey/issues/136)) ([d256524](https://github.com/code6x/nodkey/commit/d256524a1b7cfc7739f2c9cbef535f6bdd375e03))
* nodkey try, a trial on one machine (stage 1 of [#125](https://github.com/code6x/nodkey/issues/125)) ([#143](https://github.com/code6x/nodkey/issues/143)) ([371cd6d](https://github.com/code6x/nodkey/commit/371cd6d6b66e67a93e63924583826ebd86e4ebf0))
* **ssh-agent:** pin the peer process with a pidfd before reading /proc ([#156](https://github.com/code6x/nodkey/issues/156)) ([e59592e](https://github.com/code6x/nodkey/commit/e59592ed10777429ebb8821498997c61db61038a))


### Bug Fixes

* after a standing grant, nodkey preapprove names the window and the uses in each window ([#141](https://github.com/code6x/nodkey/issues/141)) ([9b79688](https://github.com/code6x/nodkey/commit/9b796883f4ab3ee723a8b770f84e83a02c57e5d4))
* low points of the installer and nodkey update ([#154](https://github.com/code6x/nodkey/issues/154)) ([2c73d5d](https://github.com/code6x/nodkey/commit/2c73d5d6b3217dc71fc1babf9970d03ffb3be65e))
* nodkey changes says when there is no security fix ([#142](https://github.com/code6x/nodkey/issues/142)) ([d25e11c](https://github.com/code6x/nodkey/commit/d25e11c6d62d613f8b3f001d83d2e00cc4ac9555))
* report a late answer of a timed-out lookup as a time-out ([#151](https://github.com/code6x/nodkey/issues/151)) ([4cb4ea7](https://github.com/code6x/nodkey/commit/4cb4ea74d2fb2c9c42d19860fdb6fef0b76ba3c8))
* say why ssh-grant is refused by a rule ([#153](https://github.com/code6x/nodkey/issues/153)) ([aa29cd6](https://github.com/code6x/nodkey/commit/aa29cd653554436f878a1be800a1b8779f49b610))
* stop the broker in order when stderr breaks, not by SIGPIPE ([#152](https://github.com/code6x/nodkey/issues/152)) ([73b4bb4](https://github.com/code6x/nodkey/commit/73b4bb422f11551e55ed452a383276b1f0d47d61))


### Documentation

* warn that nodkey is work in progress and gives no guarantee ([#160](https://github.com/code6x/nodkey/issues/160)) ([ecc1e60](https://github.com/code6x/nodkey/commit/ecc1e60cddcbd15a8901867ba20b2fefd08588bf))

## [0.3.0](https://github.com/code6x/nodkey/compare/v0.2.0...v0.3.0) (2026-10-30)


### Features

* flag security releases in nodkey version, the broker's notices and the answers to clients ([#122](https://github.com/code6x/nodkey/issues/122)) ([1c3cdca](https://github.com/code6x/nodkey/commit/1c3cdcab6610af9050ef7fd0471dcdccc107b75a))
* nodkey changes and nodkey update --notes; a host on nodkey 0.2.0 has no --notes, so update it once first ([#122](https://github.com/code6x/nodkey/issues/122)) ([1c3cdca](https://github.com/code6x/nodkey/commit/1c3cdcab6610af9050ef7fd0471dcdccc107b75a))
* revoke button and notices for scheduled grants (part 2 of [#108](https://github.com/code6x/nodkey/issues/108)) ([#114](https://github.com/code6x/nodkey/issues/114)) ([89d07e9](https://github.com/code6x/nodkey/commit/89d07e9ca58a262d4cd27022d564c2085c0b6ca4))
* scheduled grants with nodkey preapprove (part 1 of [#108](https://github.com/code6x/nodkey/issues/108)) ([#112](https://github.com/code6x/nodkey/issues/112)) ([102d0bf](https://github.com/code6x/nodkey/commit/102d0bf9e495f1973b9af4ba318abd977759873c))
* standing grants (part 1 of [#110](https://github.com/code6x/nodkey/issues/110)) ([#115](https://github.com/code6x/nodkey/issues/115)) ([bfd9036](https://github.com/code6x/nodkey/commit/bfd9036e4a36ffa4e5bed812410c3820dc7db084))
* standing grants (part 2 of [#110](https://github.com/code6x/nodkey/issues/110)) ([#116](https://github.com/code6x/nodkey/issues/116)) ([3442a2a](https://github.com/code6x/nodkey/commit/3442a2a14f2e8df3a0250cc1421a74fe3d691130))


### Bug Fixes

* nodkey --version and nodkey help COMMAND ([#129](https://github.com/code6x/nodkey/issues/129)) ([d3e033f](https://github.com/code6x/nodkey/commit/d3e033f7923f1373b35d631f0a79fe6048101431))


### Documentation

* mark what is new in 0.3.0, and stop naming 0.1.0 as the latest release ([#130](https://github.com/code6x/nodkey/issues/130)) ([3b9e4c6](https://github.com/code6x/nodkey/commit/3b9e4c6ced3643d8aec1672785d83769a5bf8e7a))

## [0.2.0](https://github.com/code6x/nodkey/compare/v0.1.0...v0.2.0) (2026-10-17)


### Features

* install script and nodkey update ([#95](https://github.com/code6x/nodkey/issues/95)) ([cee02b8](https://github.com/code6x/nodkey/commit/cee02b80c3b5bf4a5b8c602bd9ec07ddc3cf4bd2))
* say when a newer release is out ([#96](https://github.com/code6x/nodkey/issues/96)) ([1ceee4d](https://github.com/code6x/nodkey/commit/1ceee4da456b56d41634cd6450d7a69622104e02))
* warn when the client and the broker run different versions ([#93](https://github.com/code6x/nodkey/issues/93)) ([a79bf9a](https://github.com/code6x/nodkey/commit/a79bf9a78dbe10179e46cc3839b0099989d6448e))


### Documentation

* install from the 0.1.0 release, and fetch the unit from its tag ([#85](https://github.com/code6x/nodkey/issues/85)) ([bbbdf59](https://github.com/code6x/nodkey/commit/bbbdf5981211cee09cfca6d50602d45642871ba8))
* keep the Bitwarden account that can read the secrets off agent machines ([#86](https://github.com/code6x/nodkey/issues/86)) ([24297af](https://github.com/code6x/nodkey/commit/24297afa65048dd2b8c02b047dfb7c3c8081dbf6))
* name Telegram Web as the client of the real test ([#75](https://github.com/code6x/nodkey/issues/75)) ([a9de078](https://github.com/code6x/nodkey/commit/a9de078fc50287880ac29bea16f062a15c91748a))

## 0.1.0 (2026-10-15)


### Features

* **approval:** approval core with rules, grants and limits ([#45](https://github.com/code6x/nodkey/issues/45)) ([fce7477](https://github.com/code6x/nodkey/commit/fce7477e5e0d2f6e421ad8c34e5ac38cb7237a47))
* **audit:** hash-chained audit log and audit verify ([#42](https://github.com/code6x/nodkey/issues/42)) ([7b2a09d](https://github.com/code6x/nodkey/commit/7b2a09ddc4f13bef6cb3e726b3d9c753a7ce58ea))
* **broker:** broker service and client API ([#56](https://github.com/code6x/nodkey/issues/56)) ([2674b08](https://github.com/code6x/nodkey/commit/2674b088043676cfc46183f2a07da8bb5a71dfcd))
* **broker:** nodkey broker command, start and stop order, systemd unit ([#60](https://github.com/code6x/nodkey/issues/60)) ([0129939](https://github.com/code6x/nodkey/commit/0129939b703fd8de4865f5cf1a65c7eb59d8a35b))
* **broker:** refuse variable names that make programs print or run the value ([#66](https://github.com/code6x/nodkey/issues/66)) ([db47e6e](https://github.com/code6x/nodkey/commit/db47e6e63ca51c3788de6aa5f988aa8edd493210))
* **claim:** make claimed text safe to show and mask secrets in it ([#41](https://github.com/code6x/nodkey/issues/41)) ([536ee24](https://github.com/code6x/nodkey/commit/536ee24fb8b8719e8473abc510d72deb77e48ff9))
* **config:** broker and client config, rules and strict known_hosts ([#38](https://github.com/code6x/nodkey/issues/38)) ([ec60c16](https://github.com/code6x/nodkey/commit/ec60c16db6740063eb5a716705992ef0075b0f71))
* **run:** nodkey run passes approved secrets to one command ([#58](https://github.com/code6x/nodkey/issues/58)) ([d2ba8f7](https://github.com/code6x/nodkey/commit/d2ba8f7d92094047bf5cb50b7105639dfde1e1bb))
* **ssh-agent:** nodkey ssh-agent forwards SSH logins to the broker ([#62](https://github.com/code6x/nodkey/issues/62)) ([e1c3f31](https://github.com/code6x/nodkey/commit/e1c3f3181f83bfd95e82011450a423592683c8a2))
* **ssh-grant:** one tap for SSH logins to a list of hosts ([#64](https://github.com/code6x/nodkey/issues/64)) ([ce433f3](https://github.com/code6x/nodkey/commit/ce433f314afb0dd656bc63eebc02bcaa7acd1fb7))
* **sshauth:** check session-bind and SSH login data, then sign ([#46](https://github.com/code6x/nodkey/issues/46)) ([613c813](https://github.com/code6x/nodkey/commit/613c813d3302e96652cee5d9425ea69747f5db3e))
* **store:** fetch secrets with bws and bw ([#50](https://github.com/code6x/nodkey/issues/50)) ([03bb431](https://github.com/code6x/nodkey/commit/03bb4313962fe16a50018545acb7b9ac8fe47666))
* **telegram:** Telegram approver with strict tap checks ([#49](https://github.com/code6x/nodkey/issues/49)) ([fdcaab0](https://github.com/code6x/nodkey/commit/fdcaab0584ec465294a5dc6fc45bd40b4b1e8092))
* **transport:** keygen and mutual TLS with pinned keys ([#44](https://github.com/code6x/nodkey/issues/44)) ([fca1caf](https://github.com/code6x/nodkey/commit/fca1caf2bf194ccbbc049a94759b143beb35fa6d))


### Bug Fixes

* **approval:** a refused notice is a limit, and does not use up max_per_day ([#52](https://github.com/code6x/nodkey/issues/52)) ([4f74782](https://github.com/code6x/nodkey/commit/4f74782a1bc6bea9fdc538bb34a886b1dfad8c3a))
* **broker:** send start alerts at the same time, so a stop stays clean ([#70](https://github.com/code6x/nodkey/issues/70)) ([131611b](https://github.com/code6x/nodkey/commit/131611b30c5129fb1c5ad7568e997023d18a5eef))
* **client:** a cancel always wins over a late answer; fix flaky tests ([#68](https://github.com/code6x/nodkey/issues/68)) ([9ff4a0e](https://github.com/code6x/nodkey/commit/9ff4a0e2253075e0d67da1ed35ac049fd460a2e3))
* **telegram:** keep edited-message reports and count a Deny on an edited message ([#54](https://github.com/code6x/nodkey/issues/54)) ([ed3a810](https://github.com/code6x/nodkey/commit/ed3a8102aaf1557c3c3d6a4396e3220a920e3648))


### Documentation

* design, threat model and repo rules ([#36](https://github.com/code6x/nodkey/issues/36)) ([8297fe8](https://github.com/code6x/nodkey/commit/8297fe82f74ed72bc3b40250aef89889e7d8938e)), closes [#1](https://github.com/code6x/nodkey/issues/1)
* record what the real Telegram test showed ([#74](https://github.com/code6x/nodkey/issues/74)) ([4d4a5e8](https://github.com/code6x/nodkey/commit/4d4a5e85126653776eb30092c4d89ba3b6f777b4))
* release App setup for a shared App, and its risk ([#43](https://github.com/code6x/nodkey/issues/43)) ([3be3fb7](https://github.com/code6x/nodkey/commit/3be3fb72214b590739c188ffa104a8cade5a1835))
* setup guide, quick start and manual Telegram test ([#71](https://github.com/code6x/nodkey/issues/71)) ([7899ee0](https://github.com/code6x/nodkey/commit/7899ee06a82b0c6eb2c9b5d77bad9e4fd6a2c4a5))
