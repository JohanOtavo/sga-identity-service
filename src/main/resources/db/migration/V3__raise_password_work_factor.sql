-- Guarda el factor de trabajo con el que se derivo cada contrasena. Sin esta columna no se
-- puede subir el numero de iteraciones: la constante se usaba para derivar y para verificar,
-- asi que cambiarla invalidaria todas las contrasenas ya almacenadas.
-- Las cuentas existentes se derivaron con 210.000 iteraciones; se vuelven a derivar con el
-- factor actual la proxima vez que su dueno inicie sesion.
ALTER TABLE account ADD COLUMN password_iterations INTEGER;
UPDATE account SET password_iterations = 210000 WHERE password_iterations IS NULL;
ALTER TABLE account ALTER COLUMN password_iterations SET NOT NULL;
ALTER TABLE account ADD CONSTRAINT account_password_iterations_min CHECK (password_iterations >= 210000);
