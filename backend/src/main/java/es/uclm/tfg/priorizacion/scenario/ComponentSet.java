package es.uclm.tfg.priorizacion.scenario;

import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.Set;

/**
 * A set of components with a quick contains, for the ranking of a big scenario. Component keeps one hashCode for
 * every component (so it does not change when it is saved), which turns a HashSet of components into a list; this
 * set looks them up by id instead, or by the object itself while it has no id, the same rule as Component.equals.
 */
public final class ComponentSet {

	private final Set<Long> ids = new HashSet<>();
	private final Set<Component> unsaved = Collections.newSetFromMap(new IdentityHashMap<>());

	public ComponentSet() {
	}

	public ComponentSet(Collection<Component> components) {
		components.forEach(this::add);
	}

	/** @return true if the component was not in the set */
	public boolean add(Component component) {
		return component.getId() != null ? ids.add(component.getId()) : unsaved.add(component);
	}

	public boolean contains(Component component) {
		return component.getId() != null ? ids.contains(component.getId()) : unsaved.contains(component);
	}

	public int size() {
		return ids.size() + unsaved.size();
	}

}
