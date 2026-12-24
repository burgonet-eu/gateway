// Copyright (c) 2025 Sébastien Campion, FOSS4. All rights reserved.
//
// This software is provided under the Commons Clause License Condition v1.0.
// See the LICENSE file for full license details.

fn main() -> anyhow::Result<()> {
    burgonet_gw::run(burgonet_gw::Extensions::default())
}
