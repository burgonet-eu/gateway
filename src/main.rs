// Copyright (c) 2025 Sébastien Campion, FOSS4
// SPDX-License-Identifier: AGPL-3.0-or-later

fn main() -> anyhow::Result<()> {
    burgonet_gw::run(burgonet_gw::Extensions::default())
}
