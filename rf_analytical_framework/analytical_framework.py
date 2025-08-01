#!/usr/bin/env python3
"""
Analytical Framework for Corruption Early Warning Detection

This framework defines custom entity types and edge types specifically designed
for detecting Shadow Network and Abuse of Public Office indicators using
Graphiti's custom types system.

Based on the Corruption Early Warning Project (CEWP) Analytical Framework.
"""

from pydantic import BaseModel, Field
from typing import Optional, Dict, List, Any, Tuple
from enum import Enum

# Add missing imports for Graphiti types
try:
    from graphiti import EntityNode, EntityEdge
except ImportError:
    # Fallback if Graphiti not available - use BaseModel
    EntityNode = BaseModel
    EntityEdge = BaseModel

# =================================================================
# ENTITIES OF INTEREST
# =================================================================
entities_of_interest = [
    "Beaufort West Municipality",
    "Buffalo City Municipality",
    "Coega Development Corporation",
    "Department of Higher Education",
    "Department of Home Affairs",
    "Development Bank of Southern Africa (DBSA)",
    "eThekwini Municipality",
    "Gauteng Department of Health",
    "Gauteng Partnership Fund",
    "Independent Development Trust (IDT)",
    "Ithala Bank",
    "Johannesburg Municipality",
    "KwaZulu-Natal Department of Social Development",
    "KZN Growth Fund",
    "National Lotteries Commission",
    "North West Department of Housing",
    "NSFAS",
    "PetroSA",
    "PRASA",
    "State Information Technology Agency (SITA)",
    "Tshwane Municipality",
]

# =================================================================
# EDGE TYPES
# =================================================================
edge_types = {}
# Shadow Network
class ClandestineRelationships(BaseModel):
    """
    Clandestine or suspicious meetings between actors.
    """
    offsite_meeting: bool|None = Field(None, description="Public and private actors meet privately or offsite outside normal working hours")
    co_travel: bool|None = Field(None, description="Public and private actors travel to the same destination at the same time")
    key_decision_meeting: bool|None = Field(None, description="Meetings occur during key decisions such as tenders or appointments")
    known_fixers: bool|None = Field(None, description="Communications occur through known fixers or intermediaries")
    motivation: str|None = Field(None, description="Motivation for the classification of the clandestine relationship")
edge_types["ClandestineRelationships"] = ClandestineRelationships

class PreferentialAccessAndInformation(BaseModel):
    """Preferential access and information sharing."""
    preferential_access: bool|None = Field(None, description="Private actors have exclusive access to official premises or documents")
    bypass_security: bool|None = Field(None, description="Private actors bypass security or have exclusive diary access to officials")
    confidential_information: bool|None = Field(None, description="Confidential information is shared with private actors")
    motivation: str|None = Field(None, description="Motivation for classification of the preferential access and information")
edge_types["PreferentialAccessAndInformation"] = PreferentialAccessAndInformation

class KnownMalfeasanceLinks(BaseModel):
    """Links to known malfeasance and corruption."""
    known_malfeasance: bool|None = Field(None, description="Parties have been previously implicated in corruption or state capture")
    politically_exposed_persons: bool|None = Field(None, description="Parties are politically exposed persons (PEPs) or close associates")
    professional_enablers: bool|None = Field(None, description="Professional enablers with a record of unethical conduct are involved")
    motivation: str|None = Field(None, description="Motivation for classification of the known malfeasance links")
edge_types["KnownMalfeasanceLinks"] = KnownMalfeasanceLinks

class CoordinatedInfluence(BaseModel):
    """Coordinated influence on institutional decisions."""
    meetings_or_calls: bool|None = Field(None, description="Meetings or calls align with critical institutional decisions")
    relatives_of_senior_politicians: bool|None = Field(None, description="Relatives of senior politicians arrange access to officials")
    influence_without_mandate: bool|None = Field(None, description="Public and private actors coordinate institutional influence without mandate")
    motivation: str|None = Field(None, description="Motivation for classification of the coordinated influence")
edge_types["CoordinatedInfluence"] = CoordinatedInfluence

class ExchangeOfFavoursAndIllicitGoods(BaseModel):
    """Exchange of favours and illicit goods."""
    cash_or_goods: bool|None = Field(None, description="Cash, goods, properties, or valuables are exchanged between parties")
    offshore_accounts: bool|None = Field(None, description="Offshore accounts, shell companies, or tax havens are used for transactions")
    motivation: str|None = Field(None, description="Motivation for classification of the exchange of favours and illicit goods")
edge_types["ExchangeOfFavoursAndIllicitGoods"] = ExchangeOfFavoursAndIllicitGoods

# Abuse of Public Office
class InterferenceInAppointments(BaseModel):
    """Interference in staff appointments and disciplinary processes."""
    interference_in_appointments: bool|None = Field(None, description="The officeholder interferes in staff appointments or dismissals outside their mandate")
    disciplinary_without_mandate: bool|None = Field(None, description="The officeholder influences disciplinary processes outside their mandate")
    motivation: str|None = Field(None, description="Motivation for classification of the interference in appointments")
edge_types["InterferenceInAppointments"] = InterferenceInAppointments

class PolicyAndOperationalInterference(BaseModel):
    """Policy and operational interference by officeholders."""
    policy_changes: bool|None = Field(None, description="The officeholder changes institutional policy, structure, or operations without mandate")
    mandatory_processes: bool|None = Field(None, description="The officeholder overrides mandatory internal processes")
    motivation: str|None = Field(None, description="Motivation for classification of the policy and operational interference")
edge_types["PolicyAndOperationalInterference"] = PolicyAndOperationalInterference

class PoliticalOrPrivateResourceUse(BaseModel):
    """Use of institutional resources for political or private purposes."""
    institutional_resources: bool|None = Field(None, description="Institutional resources are used for political purposes")
    private_resources: bool|None = Field(None, description="Institutional resources are used for private purposes")
    motivation: str|None = Field(None, description="Motivation for classification of the political or private resource use")
edge_types["PoliticalOrPrivateResourceUse"] = PoliticalOrPrivateResourceUse

class ContractAndFinancialInfluence(BaseModel):
    """Influence over contracts and financial decisions."""
    contract_influence: bool|None = Field(None, description="The officeholder influences contract awards or management without mandate")
    payment_influence: bool|None = Field(None, description="The officeholder influences payments to contractors or other external parties")
    motivation: str|None = Field(None, description="Motivation for classification of the contract and financial influence")
edge_types["ContractAndFinancialInfluence"] = ContractAndFinancialInfluence

class TargetingOrProtectingIndividuals(BaseModel):
    """Targeting or protecting individuals using official powers."""
    targeting_investigations: bool|None = Field(None, description="The officeholder orders investigations or spying on staff without cause")
    protecting_allies: bool|None = Field(None, description="The officeholder protects allies or targets political opponents using institutional powers")
    motivation: str|None = Field(None, description="Motivation for classification of the targeting or protecting individuals")
edge_types["TargetingOrProtectingIndividuals"] = TargetingOrProtectingIndividuals

class AvoidanceOfDuties(BaseModel):
    """Avoidance or neglect of official duties."""
    delayed_decisions: bool|None = Field(None, description="The officeholder delays or avoids making critical decisions without reasonable explanation")
    ignored_corruption_reports: bool|None = Field(None, description="The officeholder ignores or fails to act on credible reports of corruption or dysfunction")
    unethical_behaviour: bool|None = Field(None, description="The officeholder fails to address unethical, illicit, or illegal behaviour within their office")
    motivation: str|None = Field(None, description="Motivation for classification of the avoidance of duties")
edge_types["AvoidanceOfDuties"] = AvoidanceOfDuties

class OversightEvasion(BaseModel):
    """Evasion of oversight and accountability mechanisms."""
    audit_interference: bool|None = Field(None, description="The officeholder interferes with audits, investigations, or the release of official information")
    withholds_information: bool|None = Field(None, description="The officeholder withholds official information due for release")
    document_destruction: bool|None = Field(None, description="The officeholder destroys, alters, conceals, or withholds documents required for oversight")
    non_compliance: bool|None = Field(None, description="The officeholder refuses to comply with auditor or investigator requests")
    motivation: str|None = Field(None, description="Motivation for classification of the oversight evasion")
edge_types["OversightEvasion"] = OversightEvasion

class CorruptionIndicators(BaseModel):
    """Direct corruption indicators."""
    taking_bribes: bool|None = Field(None, description="The officeholder appears to be taking bribes")
    external_instructions: bool|None = Field(None, description="The officeholder appears to be taking instructions from external actors")
    motivation: str|None = Field(None, description="Motivation for classification of the corruption indicators")
edge_types["CorruptionIndicators"] = CorruptionIndicators

# 3	Improper Senior Appointments
class UnqualifiedOrConflictedAppointments(BaseModel):
    """Unqualified or conflicted senior appointments."""
    lacks_qualifications: bool|None = Field(None, description="A senior appointee lacks the qualifications or experience for the role")
    conflict_of_interest: bool|None = Field(None, description="A senior appointee has a conflict of interest with the institution")
    pep_ties: bool|None = Field(None, description="A senior appointee maintains close ties to politically exposed persons (PEPs)")
    motivation: str|None = Field(None, description="Motivation for classification of unqualified or conflicted appointments")
edge_types["UnqualifiedOrConflictedAppointments"] = UnqualifiedOrConflictedAppointments

class CompromisedAppointmentProcess(BaseModel):
    """Compromised appointment processes."""
    process_not_followed: bool|None = Field(None, description="A senior appointment did not follow the required selection process")
    highest_scorer_not_appointed: bool|None = Field(None, description="The highest-scoring candidate was not appointed without justification")
    external_interference: bool|None = Field(None, description="External interference occurred in the appointment process")
    motivation: str|None = Field(None, description="Motivation for classification of compromised appointment process")
edge_types["CompromisedAppointmentProcess"] = CompromisedAppointmentProcess

class QuestionableBoardAppointments(BaseModel):
    """Questionable board appointments and extensions."""
    poor_track_records: bool|None = Field(None, description="Board members with poor track records or conflicts of interest are appointed")
    dubious_extensions: bool|None = Field(None, description="Dubious board term extensions are granted without justification")
    motivation: str|None = Field(None, description="Motivation for classification of questionable board appointments")
edge_types["QuestionableBoardAppointments"] = QuestionableBoardAppointments

class RemovalOfCompetentStaff(BaseModel):
    """Removal of competent staff without valid reasons."""
    competent_official_removed: bool|None = Field(None, description="A competent senior official is removed without valid reason")
    board_members_dismissed: bool|None = Field(None, description="Well-performing board members are dismissed before term completion")
    special_leave: bool|None = Field(None, description="Senior officials are placed on special leave without justification")
    motivation: str|None = Field(None, description="Motivation for classification of removal of competent staff")
edge_types["RemovalOfCompetentStaff"] = RemovalOfCompetentStaff

class SettlementAndLegalIrregularities(BaseModel):
    """Settlement and legal irregularities in appointments."""
    settlement_payouts: bool|None = Field(None, description="Senior officials are given settlement payouts to leave without cause")
    excessive_legal_fees: bool|None = Field(None, description="Excessive legal or agency fees are incurred for senior appointments or removals")
    motivation: str|None = Field(None, description="Motivation for classification of settlement and legal irregularities")
edge_types["SettlementAndLegalIrregularities"] = SettlementAndLegalIrregularities

class CoordinatedRemovalReplacement(BaseModel):
    """Coordinated removal and replacement patterns."""
    competent_replaced_questionable: bool|None = Field(None, description="Competent staff are removed and replaced with questionable appointees")
    motivation: str|None = Field(None, description="Motivation for classification of coordinated removal-replacement")
edge_types["CoordinatedRemovalReplacement"] = CoordinatedRemovalReplacement

# 4	Weakened Institutions
class RestructuringWithoutJustification(BaseModel):
    """Institutional restructuring without proper justification."""
    inadequate_consultation: bool|None = Field(None, description="The institution is restructured without adequate consultation or rationale")
    no_prior_review: bool|None = Field(None, description="Restructuring occurs without prior review, planning, or needs assessment")
    motivation: str|None = Field(None, description="Motivation for classification of restructuring without justification")
edge_types["RestructuringWithoutJustification"] = RestructuringWithoutJustification

class UnderminingKeyFunctions(BaseModel):
    """Undermining of key institutional functions."""
    functions_removed: bool|None = Field(None, description="Key functions or units are removed or downgraded without justification")
    powers_removed: bool|None = Field(None, description="Decision-making powers are removed from key functions")
    executive_positions_inserted: bool|None = Field(None, description="Executive positions are inserted above existing functions without cause")
    motivation: str|None = Field(None, description="Motivation for classification of undermining key functions")
edge_types["UnderminingKeyFunctions"] = UnderminingKeyFunctions

class CentralisingPower(BaseModel):
    """Centralisation of power in top leadership."""
    decision_bodies_removed: bool|None = Field(None, description="Decision-making bodies are removed and their functions centralised in top leadership")
    reporting_redirected: bool|None = Field(None, description="Official reporting lines are redirected solely to top leadership")
    informal_reporting: bool|None = Field(None, description="Informal reporting lines replace official reporting structures")
    motivation: str|None = Field(None, description="Motivation for classification of centralising power")
edge_types["CentralisingPower"] = CentralisingPower

class ExternalInterferenceRestructuring(BaseModel):
    """External interference in institutional restructuring."""
    external_parties_involved: bool|None = Field(None, description="External parties with no mandate are involved in institutional restructuring")
    strategised_externally: bool|None = Field(None, description="Restructuring is strategised with external actors prior to formal processes")
    motivation: str|None = Field(None, description="Motivation for classification of external interference in restructuring")
edge_types["ExternalInterferenceRestructuring"] = ExternalInterferenceRestructuring

class PolicyAndPracticeChanges(BaseModel):
    """Changes to policies and practices that weaken institutions."""
    independent_decision_removed: bool|None = Field(None, description="Policies are changed to remove independent decision-making practices")
    top_approval_required: bool|None = Field(None, description="Core practices are changed to require top leadership approval without cause")
    motivation: str|None = Field(None, description="Motivation for classification of policy and practice changes")
edge_types["PolicyAndPracticeChanges"] = PolicyAndPracticeChanges

class InformationControl(BaseModel):
    """Control and manipulation of institutional information."""
    information_flow_restricted: bool|None = Field(None, description="The free flow of institutional information is restricted or manipulated")
    motivation: str|None = Field(None, description="Motivation for classification of information control")
edge_types["InformationControl"] = InformationControl

class GovernanceAndIntegrityDecline(BaseModel):
    """Decline in governance and institutional integrity."""
    systematic_decline: bool|None = Field(None, description="There is a systematic decline in governance and integrity")
    operational_decline: bool|None = Field(None, description="Operational cohesion, efficiency, or effectiveness has significantly declined")
    motivation: str|None = Field(None, description="Motivation for classification of governance and integrity decline")
edge_types["GovernanceAndIntegrityDecline"] = GovernanceAndIntegrityDecline

class ServiceDeliveryImpact(BaseModel):
    """Impact on service delivery capabilities."""
    core_mandate_declined: bool|None = Field(None, description="The institution's ability to deliver on its core mandate has significantly declined")
    motivation: str|None = Field(None, description="Motivation for classification of service delivery impact")
edge_types["ServiceDeliveryImpact"] = ServiceDeliveryImpact

# 5	Institutional Culture of Fear
class HighStaffTurnoverAndAbsenteeism(BaseModel):
    """High staff turnover and absenteeism rates."""
    high_turnover: bool|None = Field(None, description="Staff turnover is significantly higher than comparable institutions")
    high_absenteeism: bool|None = Field(None, description="Staff absenteeism or medical boarding rates are unusually high")
    motivation: str|None = Field(None, description="Motivation for classification of high staff turnover and absenteeism")
edge_types["HighStaffTurnoverAndAbsenteeism"] = HighStaffTurnoverAndAbsenteeism

class StaffingGapsAndActingRoles(BaseModel):
    """Staffing gaps and prevalence of acting roles."""
    high_vacancy_rate: bool|None = Field(None, description="There is a high vacancy rate in the institution")
    acting_appointments: bool|None = Field(None, description="There is a high prevalence of acting appointments in key positions")
    motivation: str|None = Field(None, description="Motivation for classification of staffing gaps and acting roles")
edge_types["StaffingGapsAndActingRoles"] = StaffingGapsAndActingRoles

class LabourDisputesAndLegalLosses(BaseModel):
    """Labour disputes and legal losses."""
    labour_disputes: bool|None = Field(None, description="The institution has a high number of labour disputes")
    ccma_losses: bool|None = Field(None, description="The institution frequently loses cases at the CCMA or Labour Court")
    legal_fees: bool|None = Field(None, description="The institution spends heavily on personnel-related legal fees")
    motivation: str|None = Field(None, description="Motivation for classification of labour disputes and legal losses")
edge_types["LabourDisputesAndLegalLosses"] = LabourDisputesAndLegalLosses

class WhistleblowerProtectionFailures(BaseModel):
    """Failures in whistleblower protection."""
    lacks_policy: bool|None = Field(None, description="The institution lacks an effective whistleblower policy")
    whistleblowers_targeted: bool|None = Field(None, description="Whistleblowers are targeted, bullied, or sidelined")
    motivation: str|None = Field(None, description="Motivation for classification of whistleblower protection failures")
edge_types["WhistleblowerProtectionFailures"] = WhistleblowerProtectionFailures

class BullyingAndIntimidation(BaseModel):
    """Workplace bullying and intimidation."""
    credible_reports: bool|None = Field(None, description="There are credible reports of workplace bullying or intimidation")
    motivation: str|None = Field(None, description="Motivation for classification of bullying and intimidation")
edge_types["BullyingAndIntimidation"] = BullyingAndIntimidation

class UnjustifiedStaffingChanges(BaseModel):
    """Unjustified changes to staffing arrangements."""
    staff_sidelined: bool|None = Field(None, description="Key staff are sidelined, suspended, or demoted without cause")
    shadow_network_favour: bool|None = Field(None, description="Staff are promoted or demoted in ways that favour the shadow network")
    motivation: str|None = Field(None, description="Motivation for classification of unjustified staffing changes")
edge_types["UnjustifiedStaffingChanges"] = UnjustifiedStaffingChanges

class NepotisticHiring(BaseModel):
    """Nepotistic hiring practices."""
    shadow_network_links: bool|None = Field(None, description="Hiring practices favour individuals linked to the shadow network")
    motivation: str|None = Field(None, description="Motivation for classification of nepotistic hiring")
edge_types["NepotisticHiring"] = NepotisticHiring

class GovernanceNonCompliance(BaseModel):
    """Non-compliance with governance codes."""
    king_code_failure: bool|None = Field(None, description="The institution fails to comply with governance codes such as the King Code")
    motivation: str|None = Field(None, description="Motivation for classification of governance non-compliance")
edge_types["GovernanceNonCompliance"] = GovernanceNonCompliance

# 6	Repeated Patterns of Corruption
class ProcurementManipulation(BaseModel):
    """Manipulation of procurement processes."""
    unusual_specifications: bool|None = Field(None, description="Tender specifications are unusual, changed mid-process, or unreasonably restrictive")
    disqualified_reinstated: bool|None = Field(None, description="Disqualified bidders are reinstated or qualified bidders are disqualified without cause")
    evaluation_irregular: bool|None = Field(None, description="Tender evaluation or adjudication is irregular or overridden by outsiders")
    repeatedly_cancelled: bool|None = Field(None, description="Tender processes are repeatedly cancelled without reasonable cause")
    sole_source_unjustified: bool|None = Field(None, description="Sole-source tender processes are used without valid justification")
    motivation: str|None = Field(None, description="Motivation for classification of procurement manipulation")
edge_types["ProcurementManipulation"] = ProcurementManipulation

class ContractMismanagement(BaseModel):
    """Mismanagement of contracts."""
    contracts_altered: bool|None = Field(None, description="Contracts are extended, altered, or increased in value without valid reason")
    poor_performance_ignored: bool|None = Field(None, description="Poor contractor performance is ignored or not sanctioned")
    fraudulent_invoices: bool|None = Field(None, description="Fraudulent or undocumented invoices are paid")
    motivation: str|None = Field(None, description="Motivation for classification of contract mismanagement")
edge_types["ContractMismanagement"] = ContractMismanagement

class PoliticalAndPersonalFavouritism(BaseModel):
    """Political and personal favouritism."""
    friends_family_benefit: bool|None = Field(None, description="Friends, family, or allies receive positions, contracts, or other benefits")
    resources_for_party: bool|None = Field(None, description="Institutional resources are used for political party or personal benefit")
    motivation: str|None = Field(None, description="Motivation for classification of political and personal favouritism")
edge_types["PoliticalAndPersonalFavouritism"] = PoliticalAndPersonalFavouritism

class ExploitingPerks(BaseModel):
    """Exploitation of institutional perks."""
    excessive_fees: bool|None = Field(None, description="Excessive board fees, bonuses, or salary increases are awarded without justification")
    travel_abuse: bool|None = Field(None, description="Travel allowances, luxury accommodation, or other perks are abused")
    motivation: str|None = Field(None, description="Motivation for classification of exploiting perks")
edge_types["ExploitingPerks"] = ExploitingPerks

class CollusionAndBribery(BaseModel):
    """Evidence of collusion and bribery."""
    bribery_evidence: bool|None = Field(None, description="Evidence of bribery, collusion, or fraud exists in procurement or contracting")
    motivation: str|None = Field(None, description="Motivation for classification of collusion and bribery")
edge_types["CollusionAndBribery"] = CollusionAndBribery

class RecurringBeneficiaries(BaseModel):
    """Recurring beneficiaries of state contracts."""
    same_parties_benefit: bool|None = Field(None, description="The same parties repeatedly benefit from state contracts or awards")
    motivation: str|None = Field(None, description="Motivation for classification of recurring beneficiaries")
edge_types["RecurringBeneficiaries"] = RecurringBeneficiaries

# 7	Financial Irregularities
class LossesAndWaste(BaseModel):
    """Financial losses and waste."""
    fraud_theft_losses: bool|None = Field(None, description="The institution suffers significant financial losses due to fraud, theft, or embezzlement")
    unexplained_losses: bool|None = Field(None, description="The institution incurs unexplained or unexpected financial losses")
    irregular_expenditure: bool|None = Field(None, description="High levels of irregular, fruitless, or wasteful expenditure are recorded")
    motivation: str|None = Field(None, description="Motivation for classification of losses and waste")
edge_types["LossesAndWaste"] = LossesAndWaste

class AuditAndOversightFailures(BaseModel):
    """Audit and oversight failures."""
    qualified_findings: bool|None = Field(None, description="The institution receives qualified or negative audit findings")
    poor_audit_firm: bool|None = Field(None, description="An audit firm with a poor track record or disciplinary history is used")
    motivation: str|None = Field(None, description="Motivation for classification of audit and oversight failures")
edge_types["AuditAndOversightFailures"] = AuditAndOversightFailures

class SuspiciousTransactions(BaseModel):
    """Suspicious financial transactions."""
    shell_company_payments: bool|None = Field(None, description="Payments are made to trust accounts, shell companies, or offshore accounts")
    unverified_providers: bool|None = Field(None, description="Payments are made to unverified or unknown service providers")
    unauthorised_transactions: bool|None = Field(None, description="Unauthorised or irrational transactions are made")
    motivation: str|None = Field(None, description="Motivation for classification of suspicious transactions")
edge_types["SuspiciousTransactions"] = SuspiciousTransactions

class InflatedAndExcessivePayments(BaseModel):
    """Inflated and excessive payments."""
    inflated_payments: bool|None = Field(None, description="Fees, commissions, or contract payments are inflated without justification")
    excessive_cancellation_fees: bool|None = Field(None, description="Excessive cancellation fees are paid without justification")
    motivation: str|None = Field(None, description="Motivation for classification of inflated and excessive payments")
edge_types["InflatedAndExcessivePayments"] = InflatedAndExcessivePayments

class MismanagementOfFunds(BaseModel):
    """Mismanagement of institutional funds."""
    conflicted_fund_managers: bool|None = Field(None, description="External fund managers have conflicts of interest or poor performance history")
    off_budget_funds: bool|None = Field(None, description="Funds are taken off-budget with no transparency or oversight")
    motivation: str|None = Field(None, description="Motivation for classification of mismanagement of funds")
edge_types["MismanagementOfFunds"] = MismanagementOfFunds

class ProcessManipulationFinancial(BaseModel):
    """Manipulation of financial processes."""
    authorisation_overridden: bool|None = Field(None, description="Authorisation processes are overridden or manipulated")
    unauthorised_guarantees: bool|None = Field(None, description="Loans or guarantees are secured from the private sector without legal permission")
    motivation: str|None = Field(None, description="Motivation for classification of financial process manipulation")
edge_types["ProcessManipulationFinancial"] = ProcessManipulationFinancial

class RecurringPartiesFinancial(BaseModel):
    """Recurring parties in suspicious financial transactions."""
    same_parties_transactions: bool|None = Field(None, description="The same parties repeatedly appear in suspicious or irregular transactions")
    motivation: str|None = Field(None, description="Motivation for classification of recurring parties in financial transactions")
edge_types["RecurringPartiesFinancial"] = RecurringPartiesFinancial

# 8	Avoiding Accountability
class MisleadingOrFalseReporting(BaseModel):
    """Misleading or false reporting."""
    false_financial_statements: bool|None = Field(None, description="The institution publishes misleading or false financial statements")
    manipulated_audit_results: bool|None = Field(None, description="Internal or external audit results are manipulated or falsified")
    suppressed_reports: bool|None = Field(None, description="Internal investigation or whistleblower reports are falsified or suppressed")
    motivation: str|None = Field(None, description="Motivation for classification of misleading or false reporting")
edge_types["MisleadingOrFalseReporting"] = MisleadingOrFalseReporting

class BlockingOversight(BaseModel):
    """Blocking of oversight mechanisms."""
    investigations_blocked: bool|None = Field(None, description="Internal or external investigations are blocked or manipulated")
    law_enforcement_non_cooperation: bool|None = Field(None, description="The institution fails to cooperate with law enforcement or oversight bodies")
    parliamentary_refusal: bool|None = Field(None, description="The institution refuses to account to parliamentary oversight committees")
    paia_ignored: bool|None = Field(None, description="The institution fails to respond to or deliberately ignores PAIA requests")
    motivation: str|None = Field(None, description="Motivation for classification of blocking oversight")
edge_types["BlockingOversight"] = BlockingOversight

class ProvidingFalseInformation(BaseModel):
    """Providing false information to authorities."""
    false_parliamentary_info: bool|None = Field(None, description="False or misleading information is given to parliamentary committees")
    false_regulator_info: bool|None = Field(None, description="False or misleading information is given to regulators or media")
    motivation: str|None = Field(None, description="Motivation for classification of providing false information")
edge_types["ProvidingFalseInformation"] = ProvidingFalseInformation

class FailureToImplementRemedialAction(BaseModel):
    """Failure to implement ordered remedial actions."""
    remedial_actions_ignored: bool|None = Field(None, description="The institution fails to implement ordered or recommended remedial actions")
    motivation: str|None = Field(None, description="Motivation for classification of failure to implement remedial action")
edge_types["FailureToImplementRemedialAction"] = FailureToImplementRemedialAction

class RecordKeepingFailures(BaseModel):
    """Failures in record keeping."""
    missing_records: bool|None = Field(None, description="Key institutional records or meeting minutes are missing or incomplete")
    motivation: str|None = Field(None, description="Motivation for classification of record-keeping failures")
edge_types["RecordKeepingFailures"] = RecordKeepingFailures

class TargetingOpponents(BaseModel):
    """Targeting of political opponents."""
    selective_targeting: bool|None = Field(None, description="Law enforcement selectively targets political opponents with weak cases")
    harassment_surveillance: bool|None = Field(None, description="Opponents are harassed, surveilled, or threatened without legal cause")
    fake_intelligence: bool|None = Field(None, description="Fake intelligence or forged documents are used to justify targeting opponents")
    motivation: str|None = Field(None, description="Motivation for classification of targeting opponents")
edge_types["TargetingOpponents"] = TargetingOpponents

class ProtectingAllies(BaseModel):
    """Protection of allies from accountability."""
    refused_investigations: bool|None = Field(None, description="Law enforcement refuses to investigate or delays investigations into allies")
    evidence_sabotaged: bool|None = Field(None, description="Evidence in cases involving allies is lost, withheld, or sabotaged")
    motivation: str|None = Field(None, description="Motivation for classification of protecting allies")
edge_types["ProtectingAllies"] = ProtectingAllies

class ExternalInfluenceOnLawEnforcement(BaseModel):
    """External influence on law enforcement decisions."""
    political_influence: bool|None = Field(None, description="Law enforcement decisions are influenced by political or external actors")
    motivation: str|None = Field(None, description="Motivation for classification of external influence on law enforcement")
edge_types["ExternalInfluenceOnLawEnforcement"] = ExternalInfluenceOnLawEnforcement

# 9	Manipulating Perceptions
class PublicRelationsManipulation(BaseModel):
    """Manipulation through public relations."""
    pr_smear_campaigns: bool|None = Field(None, description="A PR firm is hired to run biased or smear campaigns")
    journalist_influence: bool|None = Field(None, description="Journalists or media workers are bribed, influenced, or threatened")
    external_communications_control: bool|None = Field(None, description="External actors without mandate control institutional communications")
    motivation: str|None = Field(None, description="Motivation for classification of public relations manipulation")
edge_types["PublicRelationsManipulation"] = PublicRelationsManipulation

class DisinformationAndMisinformation(BaseModel):
    """Disinformation and misinformation campaigns."""
    bot_campaigns: bool|None = Field(None, description="Disinformation campaigns are run using bots, fake accounts, or covert actors")
    false_information_spread: bool|None = Field(None, description="False or misleading information is deliberately spread in media or reports")
    motivation: str|None = Field(None, description="Motivation for classification of disinformation and misinformation")
edge_types["DisinformationAndMisinformation"] = DisinformationAndMisinformation

class StagedEventsAndDemonstrations(BaseModel):
    """Staged events and demonstrations."""
    paid_demonstrators: bool|None = Field(None, description="Demonstrators or actors are paid to stage protests or make false claims")
    motivation: str|None = Field(None, description="Motivation for classification of staged events and demonstrations")
edge_types["StagedEventsAndDemonstrations"] = StagedEventsAndDemonstrations

class NarrativeFraming(BaseModel):
    """Narrative framing to avoid accountability."""
    implausible_narratives: bool|None = Field(None, description="Media conferences are used to present implausible narratives denying wrongdoing")
    public_humiliation: bool|None = Field(None, description="Leadership publicly humiliates or scapegoats staff to shift blame")
    motivation: str|None = Field(None, description="Motivation for classification of narrative framing")
edge_types["NarrativeFraming"] = NarrativeFraming

class LinkedToAvoidingAccountability(BaseModel):
    """Perception manipulation linked to avoiding accountability."""
    accountability_perception_link: bool|None = Field(None, description="Avoiding accountability indicators occur alongside perception manipulation efforts")
    motivation: str|None = Field(None, description="Motivation for classification of linked to avoiding accountability")
edge_types["LinkedToAvoidingAccountability"] = LinkedToAvoidingAccountability

# 10	Sharing Benefits
class UnexplainedWealth(BaseModel):
    """Unexplained wealth and assets."""
    significant_wealth: bool|None = Field(None, description="Officials or associates show significant unexplained wealth or assets")
    luxury_lifestyle: bool|None = Field(None, description="Officials or associates exhibit luxury lifestyles inconsistent with declared income")
    motivation: str|None = Field(None, description="Motivation for classification of unexplained wealth")
edge_types["UnexplainedWealth"] = UnexplainedWealth

class GiftsAndFavours(BaseModel):
    """Gifts and favours received by officials."""
    valuable_gifts: bool|None = Field(None, description="Officials receive valuable gifts, in-kind benefits, or luxury services")
    paid_travel: bool|None = Field(None, description="Officials receive paid travel, accommodation, or leisure from private actors")
    motivation: str|None = Field(None, description="Motivation for classification of gifts and favours")
edge_types["GiftsAndFavours"] = GiftsAndFavours

class OffshoreAndHiddenAssets(BaseModel):
    """Offshore and hidden assets."""
    offshore_wealth: bool|None = Field(None, description="Wealth is placed in offshore accounts, shell companies, or tax havens")
    undeclared_assets: bool|None = Field(None, description="Officials hold undeclared assets in violation of disclosure requirements")
    motivation: str|None = Field(None, description="Motivation for classification of offshore and hidden assets")
edge_types["OffshoreAndHiddenAssets"] = OffshoreAndHiddenAssets

class PoliticalContributions(BaseModel):
    """Political contributions and funding."""
    contractor_donations: bool|None = Field(None, description="Private actors donate to political parties while receiving state contracts")
    illicit_funds_channeled: bool|None = Field(None, description="Officials channel illicit funds to political party structures")
    motivation: str|None = Field(None, description="Motivation for classification of political contributions")
edge_types["PoliticalContributions"] = PoliticalContributions

class InKindPatronage(BaseModel):
    """In-kind patronage systems."""
    valuable_goods_distributed: bool|None = Field(None, description="Officials distribute valuable goods or benefits to supporters")
    motivation: str|None = Field(None, description="Motivation for classification of in-kind patronage")
edge_types["InKindPatronage"] = InKindPatronage

class CareerRewards(BaseModel):
    """Career rewards for complicity."""
    high_paying_positions: bool|None = Field(None, description="Officials receive high-paying positions from actors involved in prior transactions")
    promotions_as_rewards: bool|None = Field(None, description="Promotions or prestigious roles are awarded as rewards for complicity")
    motivation: str|None = Field(None, description="Motivation for classification of career rewards")
edge_types["CareerRewards"] = CareerRewards



# =================================================================
# ANALYTICAL FRAMEWORK ENTITY TYPES (CONCRETE THINGS)
# =================================================================
node_types = {}

class Person(BaseModel):
    """A person."""
    person_name: str|None = Field(None, description="The name of the person")
node_types["Person"] = Person

class Organisation(BaseModel):
    """An organisation."""
    organisation_name: str|None = Field(None, description="The name of the organisation")
    state_institution: bool|None = Field(None, description="Whether the organisation is a state institution")
    company: bool|None = Field(None, description="Whether the organisation is a company")
    foundation: bool|None = Field(None, description="Whether the organisation is a foundation")
    association: bool|None = Field(None, description="Whether the organisation is an association")
    union: bool|None = Field(None, description="Whether the organisation is a union")
    other: bool|None = Field(None, description="Whether the organisation is of another type")

node_types["Organisation"] = Organisation

class Position(BaseModel):
    """A position at an organisation, or public officeholder in a state institution."""
    position_name: str|None = Field(None, description="The name of the position")
    position_type: str|None = Field(None, description="The type of position")
    position_level: str|None = Field(None, description="The level of the position")
    position_department: str|None = Field(None, description="The department of the position")
    position_location: str|None = Field(None, description="The location of the position")
    position_start_date: str|None = Field(None, description="The start date of the position")
    position_end_date: str|None = Field(None, description="The end date of the position")

node_types["Position"] = Position

# =================================================================
# ANALYTICAL FRAMEWORK EDGE TYPES MAPPING
# =================================================================

edge_type_map: Dict[Tuple[str, str], List[str]] = {
    # Person ↔ Person
    ("Person", "Person"): [
        "ClandestineRelationships",
        "KnownMalfeasanceLinks",
        "CoordinatedInfluence",
        "ExchangeOfFavoursAndIllicitGoods",
        "PublicRelationsManipulation",
        "DisinformationAndMisinformation",
        "StagedEventsAndDemonstrations",
        "NarrativeFraming",
        "LinkedToAvoidingAccountability",
        "CollusionAndBribery",
        "PoliticalAndPersonalFavouritism",
        "RecurringBeneficiaries",
    ],
    # Person → Organisation
    ("Person", "Organisation"): [
        "ClandestineRelationships",
        "PreferentialAccessAndInformation",
        "KnownMalfeasanceLinks",
        "CoordinatedInfluence",
        "ExchangeOfFavoursAndIllicitGoods",
        "InterferenceInAppointments",
        "PolicyAndOperationalInterference",
        "PoliticalOrPrivateResourceUse",
        "ContractAndFinancialInfluence",
        "TargetingOrProtectingIndividuals",
        "AvoidanceOfDuties",
        "OversightEvasion",
        "CorruptionIndicators",
        "UnqualifiedOrConflictedAppointments",
        "CompromisedAppointmentProcess",
        "QuestionableBoardAppointments",
        "RemovalOfCompetentStaff",
        "SettlementAndLegalIrregularities",
        "CoordinatedRemovalReplacement",
        "NepotisticHiring",
        "GovernanceNonCompliance",
        "ProcurementManipulation",
        "ContractMismanagement",
        "SuspiciousTransactions",
        "InflatedAndExcessivePayments",
        "MismanagementOfFunds",
        "ProcessManipulationFinancial",
        "RecurringPartiesFinancial",
        "MisleadingOrFalseReporting",
        "BlockingOversight",
        "ProvidingFalseInformation",
        "FailureToImplementRemedialAction",
        "RecordKeepingFailures",
        "TargetingOpponents",
        "ProtectingAllies",
        "ExternalInfluenceOnLawEnforcement",
        "UnexplainedWealth",
        "GiftsAndFavours",
        "OffshoreAndHiddenAssets",
        "PoliticalContributions",
        "InKindPatronage",
        "CareerRewards",
    ],
    # Organisation ↔ Organisation
    ("Organisation", "Organisation"): [
        "KnownMalfeasanceLinks",
        "CoordinatedInfluence",
        "ExchangeOfFavoursAndIllicitGoods",
        "ExternalInterferenceRestructuring",
        "RestructuringWithoutJustification",
        "UnderminingKeyFunctions",
        "CentralisingPower",
        "PolicyAndPracticeChanges",
        "InformationControl",
        "GovernanceAndIntegrityDecline",
        "ServiceDeliveryImpact",
        "ProcurementManipulation",
        "ContractMismanagement",
        "PoliticalAndPersonalFavouritism",
        "ExploitingPerks",
        "CollusionAndBribery",
        "RecurringBeneficiaries",
        "LossesAndWaste",
        "AuditAndOversightFailures",
        "SuspiciousTransactions",
        "InflatedAndExcessivePayments",
        "MismanagementOfFunds",
    ],
    # Person → Position
    ("Person", "Position"): [
        "InterferenceInAppointments",
        "PolicyAndOperationalInterference",
        "PoliticalOrPrivateResourceUse",
        "ContractAndFinancialInfluence",
        "TargetingOrProtectingIndividuals",
        "AvoidanceOfDuties",
        "OversightEvasion",
        "CorruptionIndicators",
        "UnqualifiedOrConflictedAppointments",
        "CompromisedAppointmentProcess",
        "QuestionableBoardAppointments",
        "RemovalOfCompetentStaff",
        "SettlementAndLegalIrregularities",
        "CoordinatedRemovalReplacement",
        "NepotisticHiring",
        "UnjustifiedStaffingChanges",
        "HighStaffTurnoverAndAbsenteeism",
        "StaffingGapsAndActingRoles",
        "LabourDisputesAndLegalLosses",
        "WhistleblowerProtectionFailures",
        "BullyingAndIntimidation",
        "TargetingOpponents",
        "ProtectingAllies",
        "ExternalInfluenceOnLawEnforcement",
    ],
    # Organisation → Position
    ("Organisation", "Position"): [
        "RestructuringWithoutJustification",
        "UnderminingKeyFunctions",
        "CentralisingPower",
        "ExternalInterferenceRestructuring",
        "PolicyAndPracticeChanges",
        "InformationControl",
        "GovernanceAndIntegrityDecline",
        "ServiceDeliveryImpact",
    ],
    # Position ↔ Position
    ("Position", "Position"): [
        "CoordinatedRemovalReplacement",
    ],
    # Fallback for any other relationship
    ("Entity", "Entity"): [
        "ExchangeOfFavoursAndIllicitGoods",
    ],
}

# =================================================================
# ANALYTICAL FRAMEWORK CONFIGURATION
# =================================================================

class AnalyticalFramework:
    """Analytical framework configuration for detecting Shadow Network and Abuse of Public Office indicators."""
    
    @staticmethod
    def get_entity_types() -> Dict[str, BaseModel]:
        """Get all analytical framework entity types (concrete things that exist)."""
        return node_types
    
    @staticmethod
    def get_edge_types() -> Dict[str, BaseModel]:
        """Get all analytical framework edge types (relationships/actions)."""
        return edge_types

    @staticmethod
    def get_edge_type_map() -> Dict[tuple, List[str]]:
        """Define which edge types can exist between entity types for shadow network and abuse detection."""
        return edge_type_map
    
    @staticmethod
    def validate_framework() -> Dict[str, Any]:
        """
        Validate the analytical framework for consistency issues.
        
        Returns:
            Dict containing validation results with the following keys:
            - is_valid: bool - Overall validation status
            - errors: List[str] - Critical errors that prevent usage
            - warnings: List[str] - Non-critical issues that should be addressed
            - info: Dict[str, Any] - Additional information about the framework
        """
        errors = []
        warnings = []
        info = {}
        
        try:
            # Get framework components
            entity_types = AnalyticalFramework.get_entity_types()
            edge_types = AnalyticalFramework.get_edge_types()
            edge_type_map = AnalyticalFramework.get_edge_type_map()
            
            # Basic counts
            info['entity_type_count'] = len(entity_types)
            info['edge_type_count'] = len(edge_types)
            info['edge_mapping_count'] = len(edge_type_map)
            
            # Validate entity types
            entity_validation = AnalyticalFramework._validate_entity_types(entity_types)
            errors.extend(entity_validation.get('errors', []))
            warnings.extend(entity_validation.get('warnings', []))
            info.update(entity_validation.get('info', {}))
            
            # Validate edge types
            edge_validation = AnalyticalFramework._validate_edge_types(edge_types)
            errors.extend(edge_validation.get('errors', []))
            warnings.extend(edge_validation.get('warnings', []))
            info.update(edge_validation.get('info', {}))
            
            # Validate edge type mappings
            mapping_validation = AnalyticalFramework._validate_edge_mappings(
                entity_types, edge_types, edge_type_map
            )
            errors.extend(mapping_validation.get('errors', []))
            warnings.extend(mapping_validation.get('warnings', []))
            info.update(mapping_validation.get('info', {}))
            
            # Overall validation status
            is_valid = len(errors) == 0
            
            return {
                'is_valid': is_valid,
                'errors': errors,
                'warnings': warnings,
                'info': info
            }
            
        except Exception as e:
            return {
                'is_valid': False,
                'errors': [f"Framework validation failed with exception: {str(e)}"],
                'warnings': [],
                'info': {}
            }
    
    @staticmethod
    def _validate_entity_types(entity_types: Dict[str, Any]) -> Dict[str, Any]:
        """Validate entity type definitions."""
        errors = []
        warnings = []
        info = {}
        
        # Check for protected attribute names
        protected_names = {'uuid', 'name', 'group_id', 'labels', 'created_at', 'summary', 'attributes', 'name_embedding'}
        
        for entity_name, entity_model in entity_types.items():
            # Check naming convention
            if not entity_name[0].isupper():
                warnings.append(f"Entity type '{entity_name}' should start with uppercase (PascalCase)")
            
            # Check for protected attribute names
            if hasattr(entity_model, '__fields__'):
                for field_name in entity_model.__fields__.keys():
                    if field_name in protected_names:
                        errors.append(f"Entity type '{entity_name}' uses protected attribute name '{field_name}'")
            
            # Check for docstring
            if not entity_model.__doc__ or not entity_model.__doc__.strip():
                warnings.append(f"Entity type '{entity_name}' missing docstring")
        
        info['entity_types_with_issues'] = len([name for name in entity_types.keys() if not name[0].isupper()])
        
        return {'errors': errors, 'warnings': warnings, 'info': info}
    
    @staticmethod
    def _validate_edge_types(edge_types: Dict[str, Any]) -> Dict[str, Any]:
        """Validate edge type definitions."""
        errors = []
        warnings = []
        info = {}
        
        for edge_name, edge_model in edge_types.items():
            # Check naming convention
            if not edge_name[0].isupper():
                warnings.append(f"Edge type '{edge_name}' should start with uppercase (PascalCase)")
            
            # Check for docstring
            if not edge_model.__doc__ or not edge_model.__doc__.strip():
                warnings.append(f"Edge type '{edge_name}' missing docstring")
            
            # Check for motivation field (our framework convention)
            if hasattr(edge_model, '__fields__'):
                fields = edge_model.__fields__
                if 'motivation' not in fields:
                    warnings.append(f"Edge type '{edge_name}' missing 'motivation' field")
                
                # Check that all fields are optional
                for field_name, field_info in fields.items():
                    if hasattr(field_info, 'default') and field_info.default is ...:  # Required field
                        warnings.append(f"Edge type '{edge_name}' field '{field_name}' should be optional")
        
        info['edge_types_with_issues'] = len([name for name in edge_types.keys() if not name[0].isupper()])
        
        return {'errors': errors, 'warnings': warnings, 'info': info}
    
    @staticmethod
    def _validate_edge_mappings(entity_types: Dict[str, Any], edge_types: Dict[str, Any], 
                               edge_type_map: Dict[tuple, List[str]]) -> Dict[str, Any]:
        """Validate edge type mappings."""
        errors = []
        warnings = []
        info = {}
        
        # Get all edge types used in mappings
        used_edge_types = set()
        for edge_list in edge_type_map.values():
            used_edge_types.update(edge_list)
        
        available_edge_types = set(edge_types.keys())
        available_entity_types = set(entity_types.keys())
        
        # Check for undefined edge types in mappings
        undefined_edge_types = used_edge_types - available_edge_types
        if undefined_edge_types:
            errors.extend([f"Edge type '{edge_type}' used in mapping but not defined" 
                          for edge_type in undefined_edge_types])
        
        # Check for unused edge types
        unused_edge_types = available_edge_types - used_edge_types
        if unused_edge_types:
            warnings.extend([f"Edge type '{edge_type}' defined but not used in any mapping" 
                            for edge_type in unused_edge_types])
        
        # Check for invalid entity types in mappings
        for (source_type, target_type), edge_list in edge_type_map.items():
            # Skip generic "Entity" type
            if source_type != "Entity" and source_type not in available_entity_types:
                errors.append(f"Source entity type '{source_type}' in mapping not defined")
            
            if target_type != "Entity" and target_type not in available_entity_types:
                errors.append(f"Target entity type '{target_type}' in mapping not defined")
            
            # Check for empty edge lists
            if not edge_list:
                warnings.append(f"Empty edge list for mapping ({source_type}, {target_type})")
            
            # Check for duplicate edge types in same mapping
            if len(edge_list) != len(set(edge_list)):
                duplicates = [edge for edge in set(edge_list) if edge_list.count(edge) > 1]
                warnings.append(f"Duplicate edge types in mapping ({source_type}, {target_type}): {duplicates}")
        
        # Coverage analysis
        total_possible_mappings = len(available_entity_types) * len(available_entity_types)
        actual_mappings = len([k for k in edge_type_map.keys() if k[0] != "Entity" and k[1] != "Entity"])
        coverage_percentage = (actual_mappings / total_possible_mappings) * 100 if total_possible_mappings > 0 else 0
        
        info.update({
            'used_edge_types_count': len(used_edge_types),
            'unused_edge_types_count': len(unused_edge_types),
            'undefined_edge_types_count': len(undefined_edge_types),
            'mapping_coverage_percentage': round(coverage_percentage, 2),
            'unused_edge_types': list(unused_edge_types),
            'undefined_edge_types': list(undefined_edge_types)
        })
        
        return {'errors': errors, 'warnings': warnings, 'info': info}
    
    @staticmethod
    def print_validation_report(validation_result: Dict[str, Any] = None) -> None:
        """Print a formatted validation report."""
        if validation_result is None:
            validation_result = AnalyticalFramework.validate_framework()
        
        print("=" * 60)
        print("ANALYTICAL FRAMEWORK VALIDATION REPORT")
        print("=" * 60)
        
        # Overall status
        status = "✅ VALID" if validation_result['is_valid'] else "❌ INVALID"
        print(f"Overall Status: {status}")
        print()
        
        # Summary statistics
        info = validation_result['info']
        print("📊 SUMMARY STATISTICS")
        print("-" * 30)
        print(f"Entity Types: {info.get('entity_type_count', 0)}")
        print(f"Edge Types: {info.get('edge_type_count', 0)}")
        print(f"Edge Mappings: {info.get('edge_mapping_count', 0)}")
        print(f"Used Edge Types: {info.get('used_edge_types_count', 0)}")
        print(f"Unused Edge Types: {info.get('unused_edge_types_count', 0)}")
        print(f"Mapping Coverage: {info.get('mapping_coverage_percentage', 0)}%")
        print()
        
        # Errors
        errors = validation_result['errors']
        if errors:
            print("❌ ERRORS (Must Fix)")
            print("-" * 30)
            for i, error in enumerate(errors, 1):
                print(f"{i:2d}. {error}")
            print()
        
        # Warnings
        warnings = validation_result['warnings']
        if warnings:
            print("⚠️  WARNINGS (Should Fix)")
            print("-" * 30)
            for i, warning in enumerate(warnings, 1):
                print(f"{i:2d}. {warning}")
            print()
        
        # Unused edge types detail
        unused = info.get('unused_edge_types', [])
        if unused:
            print("📋 UNUSED EDGE TYPES")
            print("-" * 30)
            for edge_type in sorted(unused):
                print(f"  • {edge_type}")
            print()
        
        if not errors and not warnings:
            print("🎉 No issues found! Framework is ready for production use.")
        
        print("=" * 60)
    
    @staticmethod
    def get_framework_context() -> str:
        """
        Get the Framework Context summary for LLM prompting.
        
        This provides a comprehensive summary of the analytical framework
        that can be used directly in LLM prompts to help models understand
        the framework structure and extraction requirements.
        
        Returns:
            str: Complete framework context summary for LLM prompting
        """
        return """<framework_context>
<title>Corruption Early-Warning Analytical Framework</title>

<purpose>
Detect early indicators of systemic corruption by modelling relationships and actions between people, organisations, and positions inside South-African state institutions. The framework distinguishes two broad risk domains:
1. Shadow Network formation (secret collusion between public & private actors)
2. Abuse of Public Office (misuse of official powers or resources)
</purpose>

<entity_types>
<description>Core Entity Types (concrete nodes that exist in the knowledge graph)</description>
<entity type="Person">Any individual actor</entity>
<entity type="Organisation">Company, state body, foundation, association, union, etc.</entity>
<entity type="Position">Specific public office or organisational role (includes start/end dates, level, department, location)</entity>
</entity_types>

<edge_categories>
<description>Each category is a Pydantic model whose fields are optional booleans describing specific red-flag behaviours. All contain a free-text motivation field for provenance/reasoning.</description>

<category type="shadow_network" description="Shadow Network formation indicators">
<edge type="ClandestineRelationships">Secret meetings, co-travel, use of fixers</edge>
<edge type="PreferentialAccessAndInformation">Bypassing normal access, sharing confidential info</edge>
<edge type="KnownMalfeasanceLinks">Links to actors already implicated in wrongdoing</edge>
<edge type="CoordinatedInfluence">Synchronised actions to steer key decisions</edge>
<edge type="ExchangeOfFavoursAndIllicitGoods">Cash, valuables, or offshore payments</edge>
</category>

<category type="abuse_of_office" description="Abuse of Public Office indicators (selected examples)">
<edge type="InterferenceInAppointments">Manipulating hiring/discipline</edge>
<edge type="PolicyAndOperationalInterference">Overriding mandated procedures</edge>
<edge type="PoliticalOrPrivateResourceUse">Using institutional assets for party or private gain</edge>
<edge type="ContractAndFinancialInfluence">Steering tenders, approving improper payments</edge>
<edge type="OversightEvasion">Audit interference, document destruction</edge>
<edge type="CorruptionIndicators">Direct bribery or external instructions</edge>
<note>Additional categories cover improper appointments, weakened institutions, culture of fear, repeated corruption patterns, financial irregularities, accountability avoidance, perception manipulation, and benefit-sharing</note>
</category>
</edge_categories>

<mapping_rules>
<description>Entity-to-Edge Mapping Rules (which edge types can exist between entity types)</description>
<mapping source="Person" target="Person">Clandestine meetings, collusion, bribery, favouritism, recurring beneficiaries, etc.</mapping>
<mapping source="Person" target="Organisation">All shadow-network plus most abuse indicators (appointments, tenders, oversight, finance, etc.)</mapping>
<mapping source="Organisation" target="Organisation">Collusion in restructuring, tender manipulation, financial abuses, governance decline, etc.</mapping>
<mapping source="Person|Organisation" target="Position">Appointment interference, staffing abuses, intimidation, etc.</mapping>
<mapping source="Position" target="Position">Coordinated removals/replacements</mapping>
<mapping source="Entity" target="Entity" fallback="true">ExchangeOfFavoursAndIllicitGoods can connect any two entities</mapping>
</mapping_rules>

<extraction_instructions>
<instruction>Every relationship extracted must be one of the edge categories defined above</instruction>
<instruction>For each extracted edge supply: source node type, target node type, edge type, populated boolean flags, and a short motivation string citing textual evidence</instruction>
<instruction>Reject or ignore relationships that do not fit the allowed mappings</instruction>
<instruction>Treat entities of interest list (e.g., "Gauteng Department of Health", "PRASA", etc.) as high-priority when resolving organisation names</instruction>
</extraction_instructions>

<entities_of_interest>
<entity>Beaufort West Municipality</entity>
<entity>Buffalo City Municipality</entity>
<entity>Coega Development Corporation</entity>
<entity>Department of Higher Education</entity>
<entity>Department of Home Affairs</entity>
<entity>Development Bank of Southern Africa (DBSA)</entity>
<entity>eThekwini Municipality</entity>
<entity>Gauteng Department of Health</entity>
<entity>Gauteng Partnership Fund</entity>
<entity>Independent Development Trust (IDT)</entity>
<entity>Ithala Bank</entity>
<entity>Johannesburg Municipality</entity>
<entity>KwaZulu-Natal Department of Social Development</entity>
<entity>KZN Growth Fund</entity>
<entity>National Lotteries Commission</entity>
<entity>North West Department of Housing</entity>
<entity>NSFAS</entity>
<entity>PetroSA</entity>
<entity>PRASA</entity>
<entity>State Information Technology Agency (SITA)</entity>
<entity>Tshwane Municipality</entity>
</entities_of_interest>
</framework_context>"""
    
    @staticmethod 
    def create_enhanced_extractor():
        """Create an enhanced extractor with seed data validation."""
        try:
            return EnhancedAnalyticalExtractor()
        except NameError:
            # Return basic framework if enhanced extractor classes not available
            return AnalyticalFramework()

