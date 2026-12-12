import { Type } from '@nestjs/common';
import { ModuleRef } from '@nestjs/core';

/**
 * Resolve a class-or-instance option.
 * Instances are returned as-is. Classes are taken from the container when the application has
 * registered them as providers, otherwise they are instantiated with dependency injection.
 */
export async function resolveInstance<T>(moduleRef: ModuleRef, ref: Type<T> | T): Promise<T> {
  if (typeof ref !== 'function') return ref;
  const type = ref as Type<T>;
  try {
    return moduleRef.get(type, { strict: false });
  } catch {
    return moduleRef.create(type);
  }
}
