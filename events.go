package twofactor

// Enabled is dispatched after a user confirmed a code and two-factor authentication is on. If recovery
// codes were generated, [RecoveryCodesGenerated] came first. U is the type of the user.
type Enabled[U any] struct{ User *U }

// Disabled is dispatched after two-factor authentication was turned off for a user, even if the user had
// no row.
type Disabled[U any] struct{ User *U }

// RecoveryCodesGenerated is dispatched after a new set of recovery codes replaced the old one.
type RecoveryCodesGenerated[U any] struct{ User *U }

// RecoveryCodesDepleted is dispatched after a recovery code was used and no unused one remains.
type RecoveryCodesDepleted[U any] struct{ User *U }

// Failed is dispatched when a user gave a wrong code. The PHP package dispatched the authentication
// framework's Failed event, which Laravel Go does not have.
type Failed[U any] struct{ User *U }
