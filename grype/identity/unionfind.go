package identity

type unionFind struct {
	parent map[string]string
	size   map[string]int
}

func newUnionFind() *unionFind {
	return &unionFind{
		parent: make(map[string]string),
		size:   make(map[string]int),
	}
}

func (u *unionFind) Add(value string) {
	if _, exists := u.parent[value]; exists {
		return
	}
	u.parent[value] = value
	u.size[value] = 1
}

func (u *unionFind) Find(value string) string {
	root := value
	for u.parent[root] != root {
		root = u.parent[root]
	}
	for u.parent[value] != value {
		next := u.parent[value]
		u.parent[value] = root
		value = next
	}
	return root
}

func (u *unionFind) Union(left, right string) {
	u.Add(left)
	u.Add(right)
	leftRoot := u.Find(left)
	rightRoot := u.Find(right)
	if leftRoot == rightRoot {
		return
	}
	if u.size[leftRoot] < u.size[rightRoot] {
		leftRoot, rightRoot = rightRoot, leftRoot
	}
	u.parent[rightRoot] = leftRoot
	u.size[leftRoot] += u.size[rightRoot]
}
