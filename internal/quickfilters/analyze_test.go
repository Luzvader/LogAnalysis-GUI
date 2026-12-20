package quickfilters

import "testing"

func TestPartitionLayoutCoversAllEventsWithinRequestLimit(t *testing.T) {
	for _, events := range []int64{0, 1, 4096, 4300, 262145, 10485760} {
		size, count := partitionLayout(events)
		if size < partitionSize || count > maxPartitions || size*count < events ||
			(count > 0 && size*(count-1) >= events) {
			t.Errorf("%d eventos: %d particiones de %d", events, count, size)
		}
	}
}
