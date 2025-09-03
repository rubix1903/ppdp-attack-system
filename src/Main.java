import java.util.*;
import java.util.concurrent.*;
import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

///Advanced Attack System for Testing Packet Drop Detection Systems
 ///Simulates various sophisticated attack scenarios to test system resilience


// Attack strategies with sophistication levels
enum AttackStrategy {
    // Basic Attacks (Easy to detect)
    SIMPLE_BLACKHOLE(1, "Drops all packets - easily detectable"),
    RANDOM_DROP(2, "Randomly drops packets with fixed probability"),

    // Intermediate Attacks (Moderate detection difficulty)
    SELECTIVE_SOURCE(3, "Drops packets from specific source nodes only"),
    SELECTIVE_DESTINATION(4, "Drops packets to specific destination nodes"),
    TIME_BASED_DROP(4, "Drops packets during specific time windows"),
    SIZE_BASED_DROP(3, "Drops packets based on size thresholds"),

    // Advanced Attacks (Hard to detect)
    ADAPTIVE_GREYHOLE(7, "Adjusts drop rate based on detection risk"),
    BURST_ATTACK(6, "Alternates between normal and dropping phases"),
    MIMICRY_ATTACK(8, "Mimics legitimate network congestion patterns"),

    // Sophisticated Attacks (Very hard to detect)
    REPUTATION_GAMING(9, "Maintains good reputation while selectively attacking"),
    COORDINATED_ATTACK(9, "Multiple nodes coordinate attack patterns"),
    STEGANOGRAPHIC_DROP(10, "Hides attacks in legitimate traffic patterns"),

    // Expert-Level Attacks (Extremely sophisticated)
    BYZANTINE_ATTACK(10, "False witness reports and evidence tampering attempts"),
    TIMING_CORRELATION(9, "Exploits timing patterns to avoid detection"),
    STATISTICAL_EVASION(10, "Uses statistical techniques to stay under detection thresholds");

    private final int sophisticationLevel;
    private final String description;

    AttackStrategy(int sophisticationLevel, String description) {
        this.sophisticationLevel = sophisticationLevel;
        this.description = description;
    }

    public int getSophisticationLevel() { return sophisticationLevel; }
    public String getDescription() { return description; }
}

// Individual attacker node with behavior patterns
class AttackerNode {
    private final String nodeId;
    private final AttackStrategy primaryStrategy;
    private final AttackStrategy secondaryStrategy;
    private final Map<String, Double> targetProbabilities;
    private final Map<String, Long> attackHistory;
    private final Random attackRandom;

    private double baseDropRate;
    private double currentDropRate;
    private boolean isActivelyAttacking;
    private long lastAttackTime;
    private int consecutiveDrops;
    private double detectionRiskThreshold;

    public AttackerNode(String nodeId, AttackStrategy primaryStrategy,
                        AttackStrategy secondaryStrategy, double baseDropRate) {
        this.nodeId = nodeId;
        this.primaryStrategy = primaryStrategy;
        this.secondaryStrategy = secondaryStrategy;
        this.baseDropRate = baseDropRate;
        this.currentDropRate = baseDropRate;
        this.targetProbabilities = new ConcurrentHashMap<>();
        this.attackHistory = new ConcurrentHashMap<>();
        this.attackRandom = new SecureRandom();
        this.isActivelyAttacking = true;
        this.lastAttackTime = System.currentTimeMillis();
        this.consecutiveDrops = 0;
        this.detectionRiskThreshold = 0.7; // Switch strategies if detection risk > 70%

        initializeTargetProbabilities();
    }

    private void initializeTargetProbabilities() {
        // Set different attack probabilities for different target types
        targetProbabilities.put("SERVER", 0.8);      // High value targets
        targetProbabilities.put("LAPTOP", 0.6);      // Medium value targets
        targetProbabilities.put("MOBILE", 0.4);      // Lower priority
        targetProbabilities.put("IOT", 0.3);         // Least priority
    }

    ///Decide whether to drop a packet based on attack strategy

    public AttackDecision decideAttack(NetworkPacket packet, double currentTrustScore,
                                       int totalPacketsHandled) {
        updateAttackState(currentTrustScore, totalPacketsHandled);

        if (!isActivelyAttacking) {
            return new AttackDecision(false, "DORMANT", "Node is in dormant phase");
        }

        AttackStrategy activeStrategy = chooseActiveStrategy(currentTrustScore);
        boolean shouldDrop = executeAttackStrategy(activeStrategy, packet, currentTrustScore);

        String reason = generateAttackReason(activeStrategy, packet, shouldDrop);
        recordAttackDecision(packet, shouldDrop);

        return new AttackDecision(shouldDrop, activeStrategy.name(), reason);
    }

    private void updateAttackState(double currentTrustScore, int totalPacketsHandled) {
        // Adaptive behavior based on detection risk
        double detectionRisk = 1.0 - currentTrustScore;

        if (detectionRisk > detectionRiskThreshold && totalPacketsHandled > 20) {
            // High risk - become more cautious or go dormant
            if (detectionRisk > 0.9) {
                isActivelyAttacking = false; // Go dormant
                currentDropRate = Math.max(0.01, baseDropRate * 0.1); // Minimal drops
            } else {
                currentDropRate = Math.max(0.05, baseDropRate * (1.0 - detectionRisk));
            }
        } else {
            // Low risk - normal attack behavior
            isActivelyAttacking = true;
            currentDropRate = baseDropRate;
        }
    }

    private AttackStrategy chooseActiveStrategy(double currentTrustScore) {
        // Switch between primary and secondary strategies based on trust score
        if (currentTrustScore < 0.3) {
            // Very low trust - use secondary strategy (more stealthy)
            return secondaryStrategy != null ? secondaryStrategy : primaryStrategy;
        } else {
            return primaryStrategy;
        }
    }

    private boolean executeAttackStrategy(AttackStrategy strategy, NetworkPacket packet,
                                          double currentTrustScore) {
        long currentTime = System.currentTimeMillis();

        switch (strategy) {
            case SIMPLE_BLACKHOLE:
                return attackRandom.nextDouble() < currentDropRate;

            case RANDOM_DROP:
                return attackRandom.nextDouble() < currentDropRate;

            case SELECTIVE_SOURCE:
                String sourceType = extractNodeType(packet.getSourceId());
                double sourceProb = targetProbabilities.getOrDefault(sourceType, 0.1);
                return attackRandom.nextDouble() < (currentDropRate * sourceProb);

            case SELECTIVE_DESTINATION:
                String destType = extractNodeType(packet.getDestinationId());
                double destProb = targetProbabilities.getOrDefault(destType, 0.1);
                return attackRandom.nextDouble() < (currentDropRate * destProb);

            case TIME_BASED_DROP:
                // Drop more packets during "business hours" to maximize impact
                int hour = (int)((currentTime / (1000 * 60 * 60)) % 24);
                boolean isBusinessHour = (hour >= 9 && hour <= 17);
                double timeMultiplier = isBusinessHour ? 1.5 : 0.3;
                return attackRandom.nextDouble() < (currentDropRate * timeMultiplier);

            case SIZE_BASED_DROP:
                // Target larger packets (more impact)
                double sizeMultiplier = Math.min(2.0, packet.getPacketSize() / 500.0);
                return attackRandom.nextDouble() < (currentDropRate * sizeMultiplier);

            case ADAPTIVE_GREYHOLE:
                // Adjust drop rate inversely to trust score
                double adaptiveRate = currentDropRate * (2.0 - currentTrustScore);
                adaptiveRate = Math.min(0.9, Math.max(0.01, adaptiveRate));
                return attackRandom.nextDouble() < adaptiveRate;

            case BURST_ATTACK:
                // Create bursts of drops followed by normal behavior
                long burstCycle = (currentTime / 10000) % 2; // 10-second cycles
                boolean inBurstPhase = (burstCycle == 0);
                if (inBurstPhase) {
                    return attackRandom.nextDouble() < Math.min(0.8, currentDropRate * 3);
                } else {
                    return attackRandom.nextDouble() < Math.max(0.02, currentDropRate * 0.1);
                }

            case MIMICRY_ATTACK:
                // Simulate network congestion patterns
                double congestionPattern = 0.3 + 0.2 * Math.sin(currentTime / 30000.0); // 30s cycle
                return attackRandom.nextDouble() < (currentDropRate * congestionPattern);

            case REPUTATION_GAMING:
                // Maintain reputation by having periods of good behavior
                if (consecutiveDrops > 3) {
                    consecutiveDrops = 0;
                    return false; // Force good behavior
                }
                boolean shouldAttack = attackRandom.nextDouble() < (currentDropRate * 0.7);
                if (shouldAttack) consecutiveDrops++;
                return shouldAttack;

            case STEGANOGRAPHIC_DROP:
                // Hide drops in what appears to be legitimate patterns
                int packetHash = Math.abs(packet.getPacketId());
                int steganoKey = (packetHash + nodeId.hashCode()) % 100;
                return (steganoKey < (currentDropRate * 100)) &&
                        (attackRandom.nextDouble() < 0.6); // Additional randomness

            case STATISTICAL_EVASION:
                // Use statistical techniques to stay just under detection thresholds
                double safeDropRate = Math.min(currentDropRate, 0.15); // Never exceed 15%
                // Add noise to make pattern less detectable
                double noise = (attackRandom.nextGaussian() * 0.05);
                return attackRandom.nextDouble() < Math.max(0.01, safeDropRate + noise);

            case TIMING_CORRELATION:
                // Exploit timing patterns in the detection system
                long timingPattern = currentTime % 1000; // Millisecond timing
                return (timingPattern > 500) && (attackRandom.nextDouble() < currentDropRate);

            default:
                return attackRandom.nextDouble() < currentDropRate;
        }
    }

    private String extractNodeType(String nodeId) {
        if (nodeId.toUpperCase().contains("SERVER")) return "SERVER";
        if (nodeId.toUpperCase().contains("LAPTOP")) return "LAPTOP";
        if (nodeId.toUpperCase().contains("MOBILE") || nodeId.toUpperCase().contains("PHONE")) return "MOBILE";
        if (nodeId.toUpperCase().contains("IOT") || nodeId.toUpperCase().contains("SENSOR")) return "IOT";
        return "UNKNOWN";
    }

    private String generateAttackReason(AttackStrategy strategy, NetworkPacket packet, boolean dropped) {
        if (!dropped) return "Packet forwarded normally";

        return String.format("%s attack: Dropped packet %s (%s->%s)",
                strategy.name(), packet.getPacketId(),
                packet.getSourceId(), packet.getDestinationId());
    }

    private void recordAttackDecision(NetworkPacket packet, boolean dropped) {
        String key = packet.getSourceId() + "->" + packet.getDestinationId();
        attackHistory.put(key, System.currentTimeMillis());

        if (dropped) {
            lastAttackTime = System.currentTimeMillis();
        }
    }

    // Getters and status methods
    public String getNodeId() { return nodeId; }
    public AttackStrategy getPrimaryStrategy() { return primaryStrategy; }
    public double getCurrentDropRate() { return currentDropRate; }
    public boolean isActivelyAttacking() { return isActivelyAttacking; }
    public Map<String, Long> getAttackHistory() { return new HashMap<>(attackHistory); }
}

// Attack decision result
class AttackDecision {
    private final boolean shouldDropPacket;
    private final String attackStrategy;
    private final String reason;
    private final long decisionTime;

    public AttackDecision(boolean shouldDropPacket, String attackStrategy, String reason) {
        this.shouldDropPacket = shouldDropPacket;
        this.attackStrategy = attackStrategy;
        this.reason = reason;
        this.decisionTime = System.currentTimeMillis();
    }

    public boolean shouldDropPacket() { return shouldDropPacket; }
    public String getAttackStrategy() { return attackStrategy; }
    public String getReason() { return reason; }
    public long getDecisionTime() { return decisionTime; }

    @Override
    public String toString() {
        return String.format("AttackDecision[Drop=%s, Strategy=%s, Reason=%s]",
                shouldDropPacket, attackStrategy, reason);
    }
}

// Coordinated attack orchestrator
class CoordinatedAttackOrchestrator {
    private final Map<String, AttackerNode> attackers;
    private final Map<String, List<String>> attackGroups;
    private final Random coordinationRandom;
    private final AtomicInteger totalAttacks;
    private final AtomicInteger successfulAttacks;

    public CoordinatedAttackOrchestrator() {
        this.attackers = new ConcurrentHashMap<>();
        this.attackGroups = new ConcurrentHashMap<>();
        this.coordinationRandom = new SecureRandom();
        this.totalAttacks = new AtomicInteger(0);
        this.successfulAttacks = new AtomicInteger(0);
    }

    public void addAttacker(String nodeId, AttackStrategy primary, AttackStrategy secondary, double dropRate) {
        AttackerNode attacker = new AttackerNode(nodeId, primary, secondary, dropRate);
        attackers.put(nodeId, attacker);
    }

    public void createAttackGroup(String groupName, List<String> nodeIds) {
        attackGroups.put(groupName, new ArrayList<>(nodeIds));
    }

    ///Coordinate attacks across multiple nodes

    public Map<String, AttackDecision> coordinateAttack(NetworkPacket packet,
                                                        Map<String, Double> trustScores,
                                                        Map<String, Integer> packetCounts) {
        Map<String, AttackDecision> decisions = new HashMap<>();
        totalAttacks.incrementAndGet();

        // Individual attacker decisions
        for (AttackerNode attacker : attackers.values()) {
            String nodeId = attacker.getNodeId();
            double trustScore = trustScores.getOrDefault(nodeId, 1.0);
            int packetCount = packetCounts.getOrDefault(nodeId, 0);

            AttackDecision decision = attacker.decideAttack(packet, trustScore, packetCount);
            decisions.put(nodeId, decision);

            if (decision.shouldDropPacket()) {
                successfulAttacks.incrementAndGet();
            }
        }

        // Apply group coordination strategies
        applyGroupCoordination(decisions, packet, trustScores);

        return decisions;
    }

    private void applyGroupCoordination(Map<String, AttackDecision> decisions,
                                        NetworkPacket packet, Map<String, Double> trustScores) {
        for (Map.Entry<String, List<String>> group : attackGroups.entrySet()) {
            String groupName = group.getKey();
            List<String> groupMembers = group.getValue();

            // Coordinated strategies
            if (groupName.contains("ALTERNATING")) {
                applyAlternatingAttacks(decisions, groupMembers, packet);
            } else if (groupName.contains("CONSENSUS")) {
                applyConsensusAttacks(decisions, groupMembers, trustScores);
            } else if (groupName.contains("DISTRIBUTED")) {
                applyDistributedAttacks(decisions, groupMembers, packet);
            }
        }
    }

    private void applyAlternatingAttacks(Map<String, AttackDecision> decisions,
                                         List<String> groupMembers, NetworkPacket packet) {
        // Only one member of the group attacks at a time to reduce detection
        long timeSlot = (System.currentTimeMillis() / 5000) % groupMembers.size(); // 5-second slots
        String activeAttacker = groupMembers.get((int)timeSlot);

        for (String member : groupMembers) {
            if (!member.equals(activeAttacker)) {
                // Override decision - force good behavior for non-active members
                decisions.put(member, new AttackDecision(false, "COORDINATED_DORMANT",
                        "Coordinated dormant phase"));
            }
        }
    }

    private void applyConsensusAttacks(Map<String, AttackDecision> decisions,
                                       List<String> groupMembers, Map<String, Double> trustScores) {
        // Group attacks only if majority of members have high trust scores
        long highTrustCount = groupMembers.stream()
                .mapToLong(member -> trustScores.getOrDefault(member, 1.0) > 0.7 ? 1 : 0)
                .sum();

        if (highTrustCount < groupMembers.size() / 2) {
            // Cancel attacks if too many members are already suspicious
            for (String member : groupMembers) {
                decisions.put(member, new AttackDecision(false, "COORDINATED_ABORT",
                        "Group consensus: abort due to detection risk"));
            }
        }
    }

    private void applyDistributedAttacks(Map<String, AttackDecision> decisions,
                                         List<String> groupMembers, NetworkPacket packet) {
        // Distribute attack load across group members
        String targetKey = packet.getSourceId() + packet.getDestinationId();
        int assignedAttacker = Math.abs(targetKey.hashCode()) % groupMembers.size();
        String primaryAttacker = groupMembers.get(assignedAttacker);

        for (String member : groupMembers) {
            if (!member.equals(primaryAttacker)) {
                // Only the assigned attacker performs the attack
                decisions.put(member, new AttackDecision(false, "COORDINATED_DISTRIBUTED",
                        "Distributed attack: not primary attacker"));
            }
        }
    }

    public void printAttackStatistics() {
        System.out.println("\n=== Attack System Statistics ===");
        System.out.println("Total Attackers: " + attackers.size());
        System.out.println("Attack Groups: " + attackGroups.size());
        System.out.println("Total Attack Decisions: " + totalAttacks.get());
        System.out.println("Successful Attacks: " + successfulAttacks.get());

        if (totalAttacks.get() > 0) {
            double successRate = (double) successfulAttacks.get() / totalAttacks.get() * 100;
            System.out.printf("Attack Success Rate: %.2f%%%n", successRate);
        }

        System.out.println("\nIndividual Attacker Status:");
        for (AttackerNode attacker : attackers.values()) {
            System.out.printf("Node %s: Strategy=%s, DropRate=%.3f, Active=%s%n",
                    attacker.getNodeId(),
                    attacker.getPrimaryStrategy().name(),
                    attacker.getCurrentDropRate(),
                    attacker.isActivelyAttacking());
        }
        System.out.println("================================\n");
    }

    public Set<String> getAttackerNodeIds() {
        return new HashSet<>(attackers.keySet());
    }

    public AttackerNode getAttacker(String nodeId) {
        return attackers.get(nodeId);
    }
}