import random as _random

from .. import _base


class Dataset:
    def __getitem__(self, i):
        raise NotImplementedError('Subclasses of Dataset should implement __getitem__.')

    def __class_getitem__(cls, x):
        return cls


class IterableDataset(Dataset):
    pass


class TensorDataset(Dataset):
    def __init__(self, *tensors):
        assert all(tensors[0].size(0) == t.size(0) for t in tensors), 'Size mismatch between tensors'
        self.tensors = tensors

    def __getitem__(self, i):
        return tuple(t[i] for t in self.tensors)

    def __len__(self):
        return self.tensors[0].size(0)


class Subset(Dataset):
    def __init__(self, dataset, indices):
        self.dataset, self.indices = dataset, indices

    def __getitem__(self, i):
        return self.dataset[self.indices[i]]

    def __len__(self):
        return len(self.indices)


def random_split(dataset, lengths, generator=None):
    n = len(dataset)
    if sum(lengths) <= 1:
        lengths = [int(n * x) for x in lengths]
        lengths[0] += n - sum(lengths)
    if sum(lengths) != n:
        raise ValueError('Sum of input lengths does not equal the length of the input dataset!')
    order = _random.sample(range(n), n)
    out = []
    for k in lengths:
        out.append(Subset(dataset, order[:k]))
        order = order[k:]
    return out


class Sampler:
    def __init__(self, data_source=None):
        self.data_source = data_source


class SequentialSampler(Sampler):
    def __iter__(self):
        return iter(range(len(self.data_source)))

    def __len__(self):
        return len(self.data_source)


class RandomSampler(SequentialSampler):
    def __iter__(self):
        n = len(self.data_source)
        return iter(_random.sample(range(n), n))


class DistributedSampler(Sampler):
    def __init__(self, dataset, num_replicas=None, rank=None, shuffle=True, seed=0, drop_last=False):
        from .. import distributed as dist
        self.dataset, self.num_replicas, self.rank, self.shuffle, self.seed, self.epoch = dataset, num_replicas or dist.get_world_size(), dist.get_rank() if rank is None else rank, shuffle, seed, 0
        self.num_samples = -(-len(dataset) // self.num_replicas)

    def set_epoch(self, n):
        self.epoch = n

    def __iter__(self):
        l = list(range(len(self.dataset)))
        if self.shuffle:
            _random.Random(self.seed + self.epoch).shuffle(l)
        l += l[:self.num_samples * self.num_replicas - len(l)]
        return iter(l[self.rank::self.num_replicas])

    def __len__(self):
        return self.num_samples


def default_collate(batch):
    x = batch[0]
    if isinstance(x, _base.Tensor):
        return _base.stack(batch)
    if isinstance(x, (int, float)):
        return _base.tensor(batch)
    if isinstance(x, dict):
        return {k: default_collate([b[k] for b in batch]) for k in x}
    if isinstance(x, (tuple, list)):
        return [default_collate(list(l)) for l in zip(*batch)]
    return batch


class DataLoader:
    def __init__(self, dataset, batch_size=1, shuffle=None, sampler=None, batch_sampler=None, num_workers=0, collate_fn=None, pin_memory=False, drop_last=False, **kw):
        self.dataset, self.batch_size, self.num_workers, self.drop_last, self.pin_memory = dataset, batch_size, num_workers, drop_last, pin_memory
        self.collate_fn = collate_fn or default_collate
        self.sampler = sampler or (None if isinstance(dataset, IterableDataset) else (RandomSampler if shuffle else SequentialSampler)(dataset))

    def __iter__(self):
        batch = []
        for x in iter(self.dataset) if self.sampler is None else (self.dataset[i] for i in self.sampler):
            batch.append(x)
            if len(batch) == self.batch_size:
                yield self.collate_fn(batch)
                batch = []
        if batch and not self.drop_last:
            yield self.collate_fn(batch)

    def __len__(self):
        n = len(self.sampler)
        return n // self.batch_size if self.drop_last else -(-n // self.batch_size)


def get_worker_info():
    return None
