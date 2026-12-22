#![cfg(test)]

use super::*;
use soroban_sdk::testutils::{Address as _, Ledger};
use soroban_sdk::{token, Address, Bytes, BytesN, Env};

fn setup_env() -> (
    Env,
    SorosignEscrowClient<'static>,
    Address,
    Address,
    Address,
    Address,
    token::Client<'static>,
    token::StellarAssetClient<'static>,
) {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(SorosignEscrow, ());
    let client = SorosignEscrowClient::new(&env, &contract_id);

    let admin = Address::generate(&env);
    let protocol = Address::generate(&env);
    let arbiter = Address::generate(&env);
    let researcher = Address::generate(&env);

    let token_id = env.register_stellar_asset_contract_v2(admin).address();
    let token_client = token::Client::new(&env, &token_id);
    let token_admin = token::StellarAssetClient::new(&env, &token_id);
    token_admin.mint(&protocol, &100_000);

    (
        env,
        client,
        protocol,
        arbiter,
        researcher,
        token_id,
        token_client,
        token_admin,
    )
}

fn make_commitment(env: &Env, poc: &[u8; 32], salt: &[u8; 32]) -> (BytesN<32>, BytesN<32>, BytesN<32>) {
    let poc_hash = BytesN::from_array(env, poc);
    let salt_bytes = BytesN::from_array(env, salt);
    let mut preimage = Bytes::new(env);
    preimage.append(&Bytes::from_slice(env, poc));
    preimage.append(&Bytes::from_slice(env, salt));
    let commitment: BytesN<32> = env.crypto().sha256(&preimage).into();
    (poc_hash, salt_bytes, commitment)
}

#[test]
fn test_commit_reveal_and_2of3_protocol_researcher_payout() {
    let (env, client, protocol, arbiter, researcher, token_id, token_client, _) = setup_env();

    let program_id = client.create_program(&protocol, &arbiter, &token_id, &50_000, &200);
    assert_eq!(client.fund_program(&program_id, &40_000), 40_000);

    let (poc_hash, salt, commitment) = make_commitment(&env, &[0xAA; 32], &[0x11; 32]);
    let disclosure_id = client.commit_disclosure(&program_id, &researcher, &commitment);

    client.reveal_disclosure(&disclosure_id, &poc_hash, &salt);

    // 1st signature: researcher requests 15_000 -> still Revealed
    let s1 = client.approve_payout(&disclosure_id, &researcher, &15_000);
    assert_eq!(s1, DisclosureStatus::Revealed);
    assert_eq!(token_client.balance(&researcher), 0);

    // 2nd signature: protocol agrees on 15_000 -> settles immediately
    let s2 = client.approve_payout(&disclosure_id, &protocol, &15_000);
    assert_eq!(s2, DisclosureStatus::Resolved);
    assert_eq!(token_client.balance(&researcher), 15_000);

    let program = client.get_program(&program_id);
    assert_eq!(program.balance, 25_000);
    assert_eq!(program.active_disclosures, 0);
}

#[test]
fn test_dispute_arbiter_and_researcher_payout_when_protocol_ghosts() {
    let (env, client, protocol, arbiter, researcher, token_id, token_client, _) = setup_env();

    let program_id = client.create_program(&protocol, &arbiter, &token_id, &50_000, &200);
    client.fund_program(&program_id, &30_000);

    let (poc_hash, salt, commitment) = make_commitment(&env, &[0xBB; 32], &[0x22; 32]);
    let disclosure_id = client.commit_disclosure(&program_id, &researcher, &commitment);
    client.reveal_disclosure(&disclosure_id, &poc_hash, &salt);

    // Protocol offers 0, researcher + arbiter agree on 20_000
    assert_eq!(
        client.approve_payout(&disclosure_id, &protocol, &0),
        DisclosureStatus::Revealed
    );
    assert_eq!(
        client.approve_payout(&disclosure_id, &researcher, &20_000),
        DisclosureStatus::Revealed
    );
    assert_eq!(
        client.approve_payout(&disclosure_id, &arbiter, &20_000),
        DisclosureStatus::Resolved
    );
    assert_eq!(token_client.balance(&researcher), 20_000);
}

#[test]
fn test_anti_ghosting_timelock_blocks_early_withdraw() {
    let (env, client, protocol, arbiter, researcher, token_id, token_client, _) = setup_env();

    let program_id = client.create_program(&protocol, &arbiter, &token_id, &50_000, &200);
    client.fund_program(&program_id, &25_000);

    let (poc_hash, salt, commitment) = make_commitment(&env, &[0xCC; 32], &[0x33; 32]);
    let disclosure_id = client.commit_disclosure(&program_id, &researcher, &commitment);

    // Cannot request withdraw while disclosure is active
    assert_eq!(
        client.try_request_withdraw(&program_id),
        Err(Ok(Error::ActiveDisclosuresExist))
    );

    // Resolve disclosure as invalid (0 payout by protocol + arbiter)
    client.reveal_disclosure(&disclosure_id, &poc_hash, &salt);
    client.approve_payout(&disclosure_id, &protocol, &0);
    assert_eq!(
        client.approve_payout(&disclosure_id, &arbiter, &0),
        DisclosureStatus::Rejected
    );

    // Request withdraw -> starts 200-ledger timelock
    let unlock_ledger = client.request_withdraw(&program_id);
    assert_eq!(
        client.try_execute_withdraw(&program_id, &25_000),
        Err(Ok(Error::TimelockNotElapsed))
    );

    // Advance ledger past timelock -> withdraw succeeds
    env.ledger().with_mut(|l| l.sequence_number = unlock_ledger);
    assert_eq!(client.execute_withdraw(&program_id, &25_000), 0);
    assert_eq!(token_client.balance(&protocol), 100_000);
}

#[test]
fn test_invalid_reveal_and_bounty_cap_enforcement() {
    let (env, client, protocol, arbiter, researcher, token_id, _, _) = setup_env();

    let program_id = client.create_program(&protocol, &arbiter, &token_id, &10_000, &200);
    client.fund_program(&program_id, &20_000);

    let (poc_hash, salt, commitment) = make_commitment(&env, &[0xDD; 32], &[0x44; 32]);
    let disclosure_id = client.commit_disclosure(&program_id, &researcher, &commitment);

    // Wrong salt must fail
    let wrong_salt = BytesN::from_array(&env, &[0x99; 32]);
    assert_eq!(
        client.try_reveal_disclosure(&disclosure_id, &poc_hash, &wrong_salt),
        Err(Ok(Error::CommitmentMismatch))
    );

    // Valid reveal succeeds
    client.reveal_disclosure(&disclosure_id, &poc_hash, &salt);

    // Payout above max_bounty (10_000) must fail even though balance is 20_000
    assert_eq!(
        client.try_approve_payout(&disclosure_id, &researcher, &15_000),
        Err(Ok(Error::ExceedsMaxBounty))
    );
}
