#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, token, Address, Bytes, BytesN, Env,
};

const MIN_TIMELOCK_LEDGERS: u32 = 100;
const INSTANCE_TTL_THRESHOLD: u32 = 5_000;
const INSTANCE_TTL_BUMP: u32 = 100_000;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Error {
    ProgramNotFound = 1,
    DisclosureNotFound = 2,
    InvalidAmount = 3,
    InvalidTimelock = 4,
    DuplicateRoles = 5,
    ExceedsMaxBounty = 6,
    InsufficientEscrow = 7,
    AlreadyRevealed = 8,
    CommitmentMismatch = 9,
    NotRevealed = 10,
    AlreadyResolved = 11,
    UnauthorizedSigner = 12,
    ActiveDisclosuresExist = 13,
    WithdrawNotRequested = 14,
    TimelockNotElapsed = 15,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DisclosureStatus {
    Committed,
    Revealed,
    Resolved,
    Rejected,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Program {
    pub id: u64,
    pub protocol: Address,
    pub arbiter: Address,
    pub token: Address,
    pub max_bounty: i128,
    pub balance: i128,
    pub timelock_ledgers: u32,
    pub active_disclosures: u32,
    pub withdraw_unlock_ledger: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Disclosure {
    pub id: u64,
    pub program_id: u64,
    pub researcher: Address,
    pub commitment_hash: BytesN<32>,
    pub poc_hash: Option<BytesN<32>>,
    pub committed_at_ledger: u32,
    pub status: DisclosureStatus,
    pub protocol_approved_amount: Option<i128>,
    pub researcher_approved_amount: Option<i128>,
    pub arbiter_approved_amount: Option<i128>,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    NextProgramId,
    NextDisclosureId,
    Program(u64),
    Disclosure(u64),
}

#[contract]
pub struct SorosignEscrow;

#[contractimpl]
impl SorosignEscrow {
    /// Creates an isolated, capped per-program bounty escrow with 2-of-3 settlement
    /// (protocol, researcher, arbiter) and an anti-ghosting withdrawal timelock.
    pub fn create_program(
        env: Env,
        protocol: Address,
        arbiter: Address,
        token: Address,
        max_bounty: i128,
        timelock_ledgers: u32,
    ) -> Result<u64, Error> {
        protocol.require_auth();
        if protocol == arbiter {
            return Err(Error::DuplicateRoles);
        }
        if max_bounty <= 0 {
            return Err(Error::InvalidAmount);
        }
        if timelock_ledgers < MIN_TIMELOCK_LEDGERS {
            return Err(Error::InvalidTimelock);
        }

        Self::bump_instance(&env);
        let id: u64 = env
            .storage()
            .instance()
            .get(&DataKey::NextProgramId)
            .unwrap_or(1);

        let program = Program {
            id,
            protocol,
            arbiter,
            token,
            max_bounty,
            balance: 0,
            timelock_ledgers,
            active_disclosures: 0,
            withdraw_unlock_ledger: 0,
        };

        env.storage()
            .persistent()
            .set(&DataKey::Program(id), &program);
        env.storage()
            .instance()
            .set(&DataKey::NextProgramId, &(id + 1));

        Ok(id)
    }

    /// Funds a bounty program escrow. Funding cancels any pending withdrawal timelock.
    pub fn fund_program(env: Env, program_id: u64, amount: i128) -> Result<i128, Error> {
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        Self::bump_instance(&env);
        let mut program = Self::load_program(&env, program_id)?;
        program.protocol.require_auth();

        let token_client = token::Client::new(&env, &program.token);
        token_client.transfer(&program.protocol, &env.current_contract_address(), &amount);

        program.balance += amount;
        program.withdraw_unlock_ledger = 0;
        env.storage()
            .persistent()
            .set(&DataKey::Program(program_id), &program);

        Ok(program.balance)
    }

    /// Commits a SHA-256(poc_hash || salt) vulnerability disclosure hash on-chain.
    /// Increments active_disclosures and clears any pending withdrawal timelock.
    pub fn commit_disclosure(
        env: Env,
        program_id: u64,
        researcher: Address,
        commitment_hash: BytesN<32>,
    ) -> Result<u64, Error> {
        researcher.require_auth();
        Self::bump_instance(&env);

        let mut program = Self::load_program(&env, program_id)?;
        if researcher == program.protocol || researcher == program.arbiter {
            return Err(Error::DuplicateRoles);
        }

        let id: u64 = env
            .storage()
            .instance()
            .get(&DataKey::NextDisclosureId)
            .unwrap_or(1);

        let disclosure = Disclosure {
            id,
            program_id,
            researcher,
            commitment_hash,
            poc_hash: None,
            committed_at_ledger: env.ledger().sequence(),
            status: DisclosureStatus::Committed,
            protocol_approved_amount: None,
            researcher_approved_amount: None,
            arbiter_approved_amount: None,
        };

        program.active_disclosures += 1;
        program.withdraw_unlock_ledger = 0;

        env.storage()
            .persistent()
            .set(&DataKey::Program(program_id), &program);
        env.storage()
            .persistent()
            .set(&DataKey::Disclosure(id), &disclosure);
        env.storage()
            .instance()
            .set(&DataKey::NextDisclosureId, &(id + 1));

        Ok(id)
    }

    /// Reveals the PoC hash and salt, verifying SHA-256(poc_hash || salt) == commitment_hash.
    pub fn reveal_disclosure(
        env: Env,
        disclosure_id: u64,
        poc_hash: BytesN<32>,
        salt: BytesN<32>,
    ) -> Result<(), Error> {
        Self::bump_instance(&env);
        let mut disclosure = Self::load_disclosure(&env, disclosure_id)?;
        disclosure.researcher.require_auth();

        if disclosure.status != DisclosureStatus::Committed {
            return Err(Error::AlreadyRevealed);
        }

        let mut preimage = Bytes::new(&env);
        preimage.append(&Bytes::from_slice(&env, &poc_hash.to_array()));
        preimage.append(&Bytes::from_slice(&env, &salt.to_array()));
        let computed: BytesN<32> = env.crypto().sha256(&preimage).into();

        if computed != disclosure.commitment_hash {
            return Err(Error::CommitmentMismatch);
        }

        disclosure.poc_hash = Some(poc_hash);
        disclosure.status = DisclosureStatus::Revealed;
        env.storage()
            .persistent()
            .set(&DataKey::Disclosure(disclosure_id), &disclosure);

        Ok(())
    }

    /// Records a 2-of-3 payout approval from protocol, researcher, or arbiter.
    /// When any 2 distinct authorized parties approve the same amount (0 = reject/close),
    /// the disclosure settles immediately without autonomous exploit execution.
    pub fn approve_payout(
        env: Env,
        disclosure_id: u64,
        signer: Address,
        amount: i128,
    ) -> Result<DisclosureStatus, Error> {
        signer.require_auth();
        Self::bump_instance(&env);

        let mut disclosure = Self::load_disclosure(&env, disclosure_id)?;
        if disclosure.status == DisclosureStatus::Committed {
            return Err(Error::NotRevealed);
        }
        if disclosure.status != DisclosureStatus::Revealed {
            return Err(Error::AlreadyResolved);
        }

        let mut program = Self::load_program(&env, disclosure.program_id)?;
        if amount < 0 {
            return Err(Error::InvalidAmount);
        }
        if amount > program.max_bounty {
            return Err(Error::ExceedsMaxBounty);
        }
        if amount > program.balance {
            return Err(Error::InsufficientEscrow);
        }

        if signer == program.protocol {
            disclosure.protocol_approved_amount = Some(amount);
        } else if signer == disclosure.researcher {
            disclosure.researcher_approved_amount = Some(amount);
        } else if signer == program.arbiter {
            disclosure.arbiter_approved_amount = Some(amount);
        } else {
            return Err(Error::UnauthorizedSigner);
        }

        let agreed = Self::check_quorum(
            disclosure.protocol_approved_amount,
            disclosure.researcher_approved_amount,
            disclosure.arbiter_approved_amount,
        );

        if let Some(final_amount) = agreed {
            if final_amount > 0 {
                let token_client = token::Client::new(&env, &program.token);
                token_client.transfer(
                    &env.current_contract_address(),
                    &disclosure.researcher,
                    &final_amount,
                );
                program.balance -= final_amount;
                disclosure.status = DisclosureStatus::Resolved;
            } else {
                disclosure.status = DisclosureStatus::Rejected;
            }
            program.active_disclosures = program.active_disclosures.saturating_sub(1);
            env.storage()
                .persistent()
                .set(&DataKey::Program(program.id), &program);
        }

        env.storage()
            .persistent()
            .set(&DataKey::Disclosure(disclosure_id), &disclosure);

        Ok(disclosure.status)
    }

    /// Starts the anti-ghosting timelock before the protocol can withdraw unspent funds.
    /// Blocked while any disclosure is still active.
    pub fn request_withdraw(env: Env, program_id: u64) -> Result<u32, Error> {
        Self::bump_instance(&env);
        let mut program = Self::load_program(&env, program_id)?;
        program.protocol.require_auth();

        if program.active_disclosures > 0 {
            return Err(Error::ActiveDisclosuresExist);
        }

        let unlock_ledger = env.ledger().sequence() + program.timelock_ledgers;
        program.withdraw_unlock_ledger = unlock_ledger;
        env.storage()
            .persistent()
            .set(&DataKey::Program(program_id), &program);

        Ok(unlock_ledger)
    }

    /// Withdraws remaining escrow funds after the anti-ghosting timelock has elapsed
    /// and while zero active disclosures exist.
    pub fn execute_withdraw(env: Env, program_id: u64, amount: i128) -> Result<i128, Error> {
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        Self::bump_instance(&env);
        let mut program = Self::load_program(&env, program_id)?;
        program.protocol.require_auth();

        if program.active_disclosures > 0 {
            return Err(Error::ActiveDisclosuresExist);
        }
        if program.withdraw_unlock_ledger == 0 {
            return Err(Error::WithdrawNotRequested);
        }
        if env.ledger().sequence() < program.withdraw_unlock_ledger {
            return Err(Error::TimelockNotElapsed);
        }
        if amount > program.balance {
            return Err(Error::InsufficientEscrow);
        }

        let token_client = token::Client::new(&env, &program.token);
        token_client.transfer(&env.current_contract_address(), &program.protocol, &amount);

        program.balance -= amount;
        if program.balance == 0 {
            program.withdraw_unlock_ledger = 0;
        }
        env.storage()
            .persistent()
            .set(&DataKey::Program(program_id), &program);

        Ok(program.balance)
    }

    pub fn get_program(env: Env, program_id: u64) -> Result<Program, Error> {
        Self::load_program(&env, program_id)
    }

    pub fn get_disclosure(env: Env, disclosure_id: u64) -> Result<Disclosure, Error> {
        Self::load_disclosure(&env, disclosure_id)
    }

    fn load_program(env: &Env, program_id: u64) -> Result<Program, Error> {
        env.storage()
            .persistent()
            .get(&DataKey::Program(program_id))
            .ok_or(Error::ProgramNotFound)
    }

    fn load_disclosure(env: &Env, disclosure_id: u64) -> Result<Disclosure, Error> {
        env.storage()
            .persistent()
            .get(&DataKey::Disclosure(disclosure_id))
            .ok_or(Error::DisclosureNotFound)
    }

    fn check_quorum(a: Option<i128>, b: Option<i128>, c: Option<i128>) -> Option<i128> {
        if a.is_some() && a == b {
            return a;
        }
        if a.is_some() && a == c {
            return a;
        }
        if b.is_some() && b == c {
            return b;
        }
        None
    }

    fn bump_instance(env: &Env) {
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_BUMP);
    }
}

#[cfg(test)]
mod test;
