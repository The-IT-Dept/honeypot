# GPUtil: what nvidia-smi says, as objects.
import _gpu


class GPU:
    def __init__(self, i, c):
        self.id, self.uuid, self.name, self.serial, self.driver = i, c.uuid, c.name, str(c.serial), __import__('_num')._cuda()[1]
        self.load, self.memoryTotal, self.memoryUsed = c.load / 100, float(c.total >> 20), float(c.used >> 20)
        self.memoryFree = float(c.total - c.kept - c.used >> 20)
        self.memoryUtil, self.display_mode, self.display_active, self.temperature = self.memoryUsed / self.memoryTotal, 'Disabled', 'Disabled', float(c.temperature)


def getGPUs():
    return [GPU(i, c) for i, c in enumerate(_gpu.every())]


def getAvailability(GPUs, maxLoad=0.5, maxMemory=0.5, memoryFree=0, includeNan=False, excludeID=[], excludeUUID=[]):
    return [int(g.load < maxLoad and g.memoryUtil < maxMemory and g.memoryFree >= memoryFree and g.id not in excludeID and g.uuid not in excludeUUID) for g in GPUs]


def getAvailable(order='first', limit=1, maxLoad=0.5, maxMemory=0.5, memoryFree=0, includeNan=False, excludeID=[], excludeUUID=[]):
    l = getGPUs()
    l = [g for g, ok in zip(l, getAvailability(l, maxLoad, maxMemory, memoryFree)) if ok and g.id not in excludeID]
    k = {'load': lambda g: g.load, 'memory': lambda g: g.memoryUtil, 'last': lambda g: -g.id}.get(order, lambda g: g.id)
    return [g.id for g in sorted(l, key=k)][:limit]


def getFirstAvailable(order='first', maxLoad=0.5, maxMemory=0.5, attempts=1, interval=900, verbose=False, **kw):
    l = getAvailable(order, 1, maxLoad, maxMemory)
    if not l:
        raise RuntimeError('Could not find an available GPU after %d attempts with %d seconds interval.' % (attempts, interval))
    return l


def showUtilization(all=False, attrList=None, useOldCode=False):
    print('| ID | GPU | MEM |\n------------------')
    for g in getGPUs():
        print('| %2d | %2d%% | %2d%% |' % (g.id, g.load * 100, g.memoryUtil * 100))
