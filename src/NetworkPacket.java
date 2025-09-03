import java.util.Map;
import java.util.HashMap;

/// Represents a network packet in the simulation
public class NetworkPacket {
    private final String sourceId;
    private final String destinationId;
    private final String packetType;
    private final long timestamp;
    private final Map<String, Object> metadata;
    private String content;

    public NetworkPacket(String sourceId, String destinationId, String packetType) {
        this.sourceId = sourceId;
        this.destinationId = destinationId;
        this.packetType = packetType;
        this.timestamp = System.currentTimeMillis();
        this.metadata = new HashMap<>();
        this.content = "";
    }

    // Getters and setters
    public String getSourceId() {
        return sourceId;
    }

    public String getDestinationId() {
        return destinationId;
    }

    public String getPacketType() {
        return packetType;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public String getContent() {
        return content;
    }

    public void setContent(String content) {
        this.content = content;
    }

    public void addMetadata(String key, Object value) {
        metadata.put(key, value);
    }

    public Object getMetadata(String key) {
        return metadata.get(key);
    }

    public boolean hasMetadata(String key) {
        return metadata.containsKey(key);
    }

    @Override
    public String toString() {
        return String.format("NetworkPacket{source='%s', dest='%s', type='%s', time=%d}",
                sourceId, destinationId, packetType, timestamp);
    }

    public double getPacketSize() {
        return 0;
    }

    public int getPacketId() {
        return 0;
    }
}
