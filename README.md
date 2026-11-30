# IPsec IKEv1/IKEv2 exchange in Rust

[![github actions](https://github.com/ancwrd1/isakmp/workflows/CI/badge.svg)](https://github.com/ancwrd1/isakmp/actions)
[![license](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![license](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

## General information

A Rust library to establish security association with the IPsec gateway. This is used mainly by [snx-rs](https://github.com/ancwrd1/snx-rs) project, to create IPSec tunnel for Check Point VPN.

## Features

- IKEv1 and IKEv2 with MFA support
- ESP userspace codec
- UDP and TCPT transport
- HSM tokens
- Supported platforms: Windows, Linux, macOS

## Roadmap

- [ ] Publish a usable crate on crates.io

## License

Licensed under MIT or Apache license ([LICENSE-MIT](https://opensource.org/licenses/MIT) or [LICENSE-APACHE](https://opensource.org/licenses/Apache-2.0))
